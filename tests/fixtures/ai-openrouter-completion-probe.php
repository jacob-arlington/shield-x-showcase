<?php

use ShieldXAI\AiSettings;
use ShieldXAI\OpenRouterProvider;

$settings = AiSettings::fromWordPress();
if (!$settings->connected() || $settings->model() === '') {
    echo wp_json_encode([
        'ok' => false,
        'error_code' => 'not_configured',
        'message' => 'The AI Gateway is not connected or has no selected model.',
    ]);
    exit(2);
}

$response = (new OpenRouterProvider())->complete(
    $settings->token(),
    $settings->model(),
    [
        [
            'role' => 'system',
            'content' => 'Return only the JSON object required by the response schema.',
        ],
        [
            'role' => 'user',
            'content' => 'This is a non-sensitive SHIELD-X connection probe.',
        ],
    ],
    [
        'type' => 'object',
        'additionalProperties' => false,
        'properties' => [
            'ok' => ['type' => 'boolean'],
        ],
        'required' => ['ok'],
    ],
    256
);

echo wp_json_encode([
    'ok' => !empty($response['ok']),
    'error_code' => (string) ($response['error_code'] ?? ''),
    'message' => (string) ($response['message'] ?? ''),
    'status' => (int) ($response['status'] ?? 0),
    'model' => $settings->model(),
]);

exit(empty($response['ok']) ? 3 : 0);
