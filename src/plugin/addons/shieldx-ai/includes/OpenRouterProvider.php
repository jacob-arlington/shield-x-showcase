<?php

declare(strict_types=1);

namespace ShieldXAI;

defined('ABSPATH') || exit;

final class OpenRouterProvider implements AiProviderInterface
{
    private const API_BASE = 'https://openrouter.ai';

    /** @var callable|null */
    private $requester;

    /** @param callable|null $requester */
    public function __construct($requester = null)
    {
        $this->requester = is_callable($requester) ? $requester : null;
    }

    public function id(): string
    {
        return 'openrouter';
    }

    /** @return array<string,mixed> */
    public function testKey(string $apiKey): array
    {
        return $this->request('GET', '/api/v1/key', $apiKey, null, 15);
    }

    /**
     * Return only non-sensitive current-key usage fields suitable for the admin
     * dashboard. The raw key response can include key metadata, so it must
     * never be cached or returned to the browser unchanged.
     *
     * @return array<string,mixed>
     */
    public function keyUsage(string $apiKey): array
    {
        $response = $this->request('GET', '/api/v1/key', $apiKey, null, 15);
        if (empty($response['ok'])) {
            return $response;
        }

        $data = isset($response['data']['data']) && is_array($response['data']['data'])
            ? $response['data']['data']
            : (isset($response['data']) && is_array($response['data']) ? $response['data'] : []);

        return [
            'ok' => true,
            'error_code' => '',
            'message' => '',
            'status' => (int) ($response['status'] ?? 200),
            'data' => [
                'usage' => $this->money($data['usage'] ?? null),
                'usage_daily' => $this->money($data['usage_daily'] ?? null),
                'usage_weekly' => $this->money($data['usage_weekly'] ?? null),
                'usage_monthly' => $this->money($data['usage_monthly'] ?? null),
                'limit' => $this->money($data['limit'] ?? null),
                'limit_remaining' => $this->money($data['limit_remaining'] ?? null),
                'limit_reset' => $this->resetTime($data['limit_reset'] ?? null),
            ],
        ];
    }

    /** @return array<string,mixed> */
    public function models(string $apiKey): array
    {
        $query = http_build_query([
            'input_modalities' => 'text',
            'output_modalities' => 'text',
            'supported_parameters' => 'response_format',
            'zdr' => 'true',
        ], '', '&', PHP_QUERY_RFC3986);
        $response = $this->request('GET', '/api/v1/models?' . $query, $apiKey, null, 20);
        if (empty($response['ok'])) {
            return $response;
        }

        $models = [];
        $data = isset($response['data']['data']) && is_array($response['data']['data']) ? $response['data']['data'] : [];
        foreach ($data as $model) {
            if (!is_array($model)) {
                continue;
            }
            $normalized = $this->normalizeModel($model);
            if ($normalized !== []) {
                $models[] = $normalized;
            }
        }
        usort($models, static function (array $left, array $right): int {
            return strcasecmp((string) $left['name'], (string) $right['name']);
        });

        $response['data'] = $models;

        return $response;
    }

    /**
     * @param array<int,array<string,string>> $messages
     * @param array<string,mixed> $schema
     * @return array<string,mixed>
     */
    public function complete(string $apiKey, string $model, array $messages, array $schema, int $maxCompletionTokens = 4096, array $options = []): array
    {
        if ($model === '') {
            return $this->failure('model_required', 'Choose a compatible OpenRouter model before requesting an AI review.');
        }
        $payload = [
            'model' => $model,
            'stream' => false,
            'max_tokens' => max(256, min(131072, $maxCompletionTokens)),
            'messages' => $messages,
            'response_format' => [
                'type' => 'json_schema',
                'json_schema' => [
                    'name' => 'shieldx_file_triage',
                    'strict' => true,
                    'schema' => $schema,
                ],
            ],
        ];
        if (empty($options['allow_non_private_routing'])) {
            $payload['provider'] = [
                'zdr' => true,
                'data_collection' => 'deny',
                'require_parameters' => true,
            ];
        }
        $response = $this->request('POST', '/api/v1/chat/completions', $apiKey, $payload, 60);
        if (empty($response['ok'])) {
            return $response;
        }

        $data = isset($response['data']) && is_array($response['data']) ? $response['data'] : [];
        $choice = isset($data['choices'][0]) && is_array($data['choices'][0]) ? $data['choices'][0] : [];
        $message = isset($choice['message']) && is_array($choice['message']) ? $choice['message'] : [];
        $content = isset($message['content']) && is_string($message['content']) ? $message['content'] : '';
        if ($content === '') {
            return $this->failure('schema_invalid', 'OpenRouter returned no structured review result. Try the same selected model again.');
        }

        return [
            'ok' => true,
            'error_code' => '',
            'message' => '',
            'status' => (int) ($response['status'] ?? 200),
            'data' => $content,
            'usage' => $this->normalizeUsage(isset($data['usage']) && is_array($data['usage']) ? $data['usage'] : []),
        ];
    }

    /**
     * @param array<string,mixed>|null $payload
     * @return array<string,mixed>
     */
    private function request(string $method, string $path, string $apiKey, ?array $payload, int $timeout): array
    {
        if (trim($apiKey) === '') {
            return $this->failure('not_connected', 'Connect a valid OpenRouter API key before requesting AI analysis.');
        }
        $url = self::API_BASE . '/' . ltrim($path, '/');
        $args = [
            'method' => strtoupper($method),
            'timeout' => max(5, min(60, $timeout)),
            'redirection' => 0,
            'reject_unsafe_urls' => true,
            'sslverify' => true,
            'limit_response_size' => 1048576,
            'headers' => [
                'Authorization' => 'Bearer ' . $apiKey,
                'Accept' => 'application/json',
                'Content-Type' => 'application/json',
                'X-Title' => 'SHIELD-X AI Gateway',
            ],
        ];
        if ($payload !== null) {
            $encoded = wp_json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            if (!is_string($encoded)) {
                return $this->failure('request_encoding', 'SHIELD-X could not encode the AI review request.');
            }
            $args['body'] = $encoded;
        }

        try {
            $raw = $this->requester ? call_user_func($this->requester, $url, $args) : $this->wordPressRequest($url, $args);
        } catch (\Throwable $error) {
            return $this->failure('connection_failed', 'SHIELD-X could not contact OpenRouter. Check the server connection and try again.');
        }

        return $this->normalizeResponse($raw);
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
            return $this->failure('connection_failed', 'SHIELD-X could not contact OpenRouter. Check the server connection and try again.');
        }
        if (!is_array($response)) {
            return $this->failure('connection_failed', 'OpenRouter did not return a valid response.');
        }

        $status = isset($response['response']['code']) ? (int) $response['response']['code'] : (int) ($response['status'] ?? 0);
        $body = isset($response['body']) && is_string($response['body']) ? $response['body'] : '';
        $decoded = $body !== '' ? json_decode($body, true) : [];
        $decoded = is_array($decoded) ? $decoded : [];
        if ($status >= 200 && $status < 300) {
            return ['ok' => true, 'error_code' => '', 'message' => '', 'status' => $status, 'data' => $decoded];
        }

        $code = '';
        $providerMessage = '';
        if (isset($decoded['error']) && is_array($decoded['error']) && isset($decoded['error']['code']) && is_scalar($decoded['error']['code'])) {
            $code = strtolower((string) $decoded['error']['code']);
        }
        if (isset($decoded['error']) && is_array($decoded['error']) && isset($decoded['error']['message']) && is_scalar($decoded['error']['message'])) {
            // OpenRouter's diagnostic can identify a model-parameter mismatch,
            // but it may contain provider-specific detail. Use it only to select
            // a safe local category; it is never returned, stored, or logged.
            $providerMessage = strtolower(substr(trim((string) $decoded['error']['message']), 0, 512));
        }

        $errorCode = $this->errorCode($status, $code, $providerMessage);
        $meta = $errorCode === 'policy' ? ['policy_category' => $this->policyCategory($code)] : [];

        return $this->failure($errorCode, $this->errorMessage($status, $code, $providerMessage), $status, $meta);
    }

    /** @return array<string,mixed> */
    private function normalizeModel(array $model): array
    {
        $id = isset($model['id']) && is_scalar($model['id']) ? trim((string) $model['id']) : '';
        if ($id === '' || strlen($id) > 255) {
            return [];
        }
        $architecture = isset($model['architecture']) && is_array($model['architecture']) ? $model['architecture'] : [];
        $input = isset($architecture['input_modalities']) && is_array($architecture['input_modalities']) ? $architecture['input_modalities'] : [];
        $output = isset($architecture['output_modalities']) && is_array($architecture['output_modalities']) ? $architecture['output_modalities'] : [];
        $parameters = isset($model['supported_parameters']) && is_array($model['supported_parameters']) ? $model['supported_parameters'] : [];
        if (!in_array('text', $input, true) || !in_array('text', $output, true) || !in_array('response_format', $parameters, true)) {
            return [];
        }
        $pricing = isset($model['pricing']) && is_array($model['pricing']) ? $model['pricing'] : [];

        return [
            'id' => $id,
            'name' => isset($model['name']) && is_scalar($model['name']) ? $this->text((string) $model['name'], 255) : $id,
            'context_length' => max(0, (int) ($model['context_length'] ?? 0)),
            'prompt_price' => $this->price($pricing['prompt'] ?? ''),
            'completion_price' => $this->price($pricing['completion'] ?? ''),
            'zdr' => true,
        ];
    }

    /** @return array<string,mixed> */
    private function normalizeUsage(array $usage): array
    {
        return [
            'prompt_tokens' => max(0, (int) ($usage['prompt_tokens'] ?? 0)),
            'completion_tokens' => max(0, (int) ($usage['completion_tokens'] ?? 0)),
            'total_tokens' => max(0, (int) ($usage['total_tokens'] ?? 0)),
        ];
    }

    /** @return array<string,mixed> */
    private function failure(string $code, string $message, int $status = 0, array $meta = []): array
    {
        $failure = ['ok' => false, 'error_code' => $code, 'message' => $message, 'status' => $status, 'data' => []];
        if ($code === 'policy' && isset($meta['policy_category']) && is_string($meta['policy_category'])) {
            $failure['policy_category'] = $this->safePolicyCategory($meta['policy_category']);
        }

        return $failure;
    }

    private function errorCode(int $status, string $providerCode, string $providerMessage = ''): string
    {
        $signal = $providerCode . ' ' . $providerMessage;

        if ($status === 401) { return 'authentication'; }
        if ($status === 402 || strpos($signal, 'credit') !== false) { return 'credits'; }
        if ($status === 403 || strpos($signal, 'policy') !== false || strpos($signal, 'moderation') !== false) { return 'policy'; }
        if ($status === 429) { return 'rate_limit'; }
        if ($status === 408 || $status === 504 || $status === 524) { return 'timeout'; }
        if ($status >= 500) { return 'provider'; }
        if (strpos($signal, 'schema') !== false || strpos($signal, 'parameter') !== false || strpos($signal, 'response_format') !== false || strpos($signal, 'response format') !== false || strpos($signal, 'structured output') !== false) { return 'schema'; }
        if (strpos($signal, 'no endpoint') !== false || strpos($signal, 'provider') !== false) { return 'provider'; }

        return 'request_rejected';
    }

    private function errorMessage(int $status, string $providerCode, string $providerMessage = ''): string
    {
        $code = $this->errorCode($status, $providerCode, $providerMessage);
        $messages = [
            'authentication' => 'OpenRouter rejected the API key. Replace it with a valid key.',
            'credits' => 'OpenRouter reports that this key has no available credits for the request.',
            'policy' => 'OpenRouter or the selected model provider declined this request under its policy.',
            'rate_limit' => 'OpenRouter rate-limited this request. Wait a moment, then try again.',
            'timeout' => 'The selected model did not respond in time. Try again later or choose another compatible model.',
            'schema' => 'The selected model cannot meet SHIELD-X’s required structured JSON and private-routing settings. Choose another compatible model; SHIELD-X did not substitute one.',
            'provider' => 'The selected model has no eligible OpenRouter route for SHIELD-X’s required privacy settings. Choose another compatible model; SHIELD-X did not substitute one.',
            'request_rejected' => 'OpenRouter rejected the request. Check the selected model and provider access.',
        ];

        return $messages[$code];
    }

    private function policyCategory(string $providerCode): string
    {
        // Provider messages are diagnostics, not reliable structured policy
        // metadata. For example, a provider may call ordinary PHP source
        // "sensitive" solely because it mentions an administrator. Never infer
        // a user-facing category from that free text. Specific labels require
        // an exact machine-readable provider error code; all other refusals
        // deliberately remain the neutral provider-policy category.
        $code = strtolower(trim($providerCode));
        $categories = [
            'api_key' => 'secrets',
            'api_key_exposure' => 'secrets',
            'credential' => 'secrets',
            'credentials' => 'secrets',
            'secret' => 'secrets',
            'secrets' => 'secrets',
            'personal_data' => 'sensitive_data',
            'pii' => 'sensitive_data',
            'sensitive_data' => 'sensitive_data',
            'sensitive_personal_data' => 'sensitive_data',
            'cybersecurity' => 'cybersecurity',
            'exploit' => 'cybersecurity',
            'malware' => 'cybersecurity',
            'phishing' => 'cybersecurity',
            'ransomware' => 'cybersecurity',
            'copyright' => 'copyright',
            'sexual_content' => 'sexual_content',
            'violence_or_self_harm' => 'violence_or_self_harm',
        ];

        return $categories[$code] ?? 'provider_policy';
    }

    private function safePolicyCategory(string $category): string
    {
        $allowed = [
            'cybersecurity',
            'sensitive_data',
            'secrets',
            'copyright',
            'sexual_content',
            'violence_or_self_harm',
            'provider_policy',
        ];

        return in_array($category, $allowed, true) ? $category : 'provider_policy';
    }

    private function price($value): string
    {
        if (!is_scalar($value) || !is_numeric((string) $value)) {
            return '';
        }

        return substr((string) $value, 0, 32);
    }

    /** @param mixed $value */
    private function money($value): ?float
    {
        if (!is_scalar($value) || !is_numeric((string) $value)) {
            return null;
        }
        $amount = (float) $value;

        return is_finite($amount) && $amount >= 0 ? $amount : null;
    }

    /** @param mixed $value */
    private function resetTime($value): string
    {
        if (!is_scalar($value)) {
            return '';
        }
        $value = trim((string) $value);

        return preg_match('/^[A-Za-z0-9:._+ -]{1,80}$/', $value) ? $value : '';
    }

    private function text(string $value, int $limit): string
    {
        return function_exists('mb_substr') ? (string) mb_substr(trim($value), 0, $limit) : substr(trim($value), 0, $limit);
    }
}
