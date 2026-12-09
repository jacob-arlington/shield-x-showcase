<?php

declare(strict_types=1);

namespace ShieldXAI;

defined('ABSPATH') || exit;

final class AiGateway
{
    /** @var AiProviderInterface */
    private $provider;

    public function __construct(AiProviderInterface $provider)
    {
        $this->provider = $provider;
    }

    /**
     * @param array<string,mixed> $context
     * @return array<string,mixed>
     */
    public function execute(AiTaskInterface $task, AiSettings $settings, array $context): array
    {
        $base = [
            'ok' => false,
            'error_code' => '',
            'message' => '',
            'model' => $settings->model(),
            'provider' => $this->provider->id(),
            'policy_category' => '',
            'usage' => [],
            'data' => [],
            'prepared' => [],
        ];
        if (!$settings->connected()) {
            $base['error_code'] = 'not_connected';
            $base['message'] = 'Connect a valid OpenRouter API key before requesting AI analysis.';

            return $base;
        }
        if ($settings->model() === '') {
            $base['error_code'] = 'model_required';
            $base['message'] = 'Choose a compatible OpenRouter model before requesting AI analysis.';

            return $base;
        }

        $prepared = $task->prepare($context);
        if (empty($prepared['ok'])) {
            $base['error_code'] = (string) ($prepared['error_code'] ?? 'file_unavailable');
            $base['message'] = (string) ($prepared['message'] ?? 'The selected scanner finding could not be reviewed.');

            return $base;
        }
        $base['prepared'] = $prepared;

        // Large authenticated file reviews use a map/reduce path supplied by
        // the task. Each provider request contains one local chunk, then the
        // task deterministically combines the validated responses. This keeps
        // model context limits external while avoiding a SHIELD-X total-size
        // ceiling or an unsafe partial replacement.
        $chunkCount = method_exists($task, 'chunkCount') ? (int) call_user_func([$task, 'chunkCount'], $prepared) : 0;
        if (!empty($prepared['chunked_analysis']) && $chunkCount > 1 && method_exists($task, 'messagesForChunk') && method_exists($task, 'mergeChunkResults')) {
            return $this->executeChunked($task, $settings, $context, $prepared, $base, $chunkCount);
        }

        $maxCompletionTokens = isset($prepared['max_completion_tokens']) ? max(256, (int) $prepared['max_completion_tokens']) : 4096;
        $schema = $task->responseSchema();
        if (method_exists($task, 'responseSchemaFor')) {
            $contextSchema = call_user_func([$task, 'responseSchemaFor'], $prepared);
            if (is_array($contextSchema)) {
                $schema = $contextSchema;
            }
        }
        $response = $this->provider->complete(
            $settings->token(),
            $settings->model(),
            $task->messages($prepared),
            $schema,
            $maxCompletionTokens,
            ['allow_non_private_routing' => !empty($context['allow_non_private_routing'])]
        );
        if (empty($response['ok'])) {
            $base['error_code'] = (string) ($response['error_code'] ?? 'provider');
            $base['message'] = (string) ($response['message'] ?? 'OpenRouter could not complete the AI review.');
            if ($base['error_code'] === 'policy' && isset($response['policy_category']) && is_string($response['policy_category'])) {
                $base['policy_category'] = $response['policy_category'];
            }

            return $base;
        }

        $validated = method_exists($task, 'validateFor')
            ? call_user_func([$task, 'validateFor'], $response['data'] ?? null, $prepared)
            : $task->validate($response['data'] ?? null);
        if (empty($validated['ok'])) {
            $base['error_code'] = (string) ($validated['error_code'] ?? 'schema');
            $base['message'] = (string) ($validated['message'] ?? 'The selected model returned an invalid structured review.');

            return $base;
        }

        $base['ok'] = true;
        $base['data'] = $validated['data'];
        $base['usage'] = isset($response['usage']) && is_array($response['usage']) ? $response['usage'] : [];

        return $base;
    }

    /**
     * @param array<string,mixed> $context
     * @param array<string,mixed> $prepared
     * @param array<string,mixed> $base
     * @return array<string,mixed>
     */
    private function executeChunked(AiTaskInterface $task, AiSettings $settings, array $context, array $prepared, array $base, int $chunkCount): array
    {
        $responses = [];
        $usage = [
            'prompt_tokens' => 0,
            'completion_tokens' => 0,
            'total_tokens' => 0,
        ];
        $schemaPrepared = $prepared;
        $schemaPrepared['analysis_only'] = true;
        $schema = $task->responseSchema();
        if (method_exists($task, 'responseSchemaFor')) {
            $contextSchema = call_user_func([$task, 'responseSchemaFor'], $schemaPrepared);
            if (is_array($contextSchema)) {
                $schema = $contextSchema;
            }
        }

        for ($index = 0; $index < $chunkCount; $index++) {
            $messages = call_user_func([$task, 'messagesForChunk'], $prepared, $index);
            if (!is_array($messages) || $messages === []) {
                $base['error_code'] = 'file_unavailable';
                $base['message'] = 'SHIELD-X could not prepare one of the authenticated review chunks.';

                return $base;
            }
            $maxCompletionTokens = isset($schemaPrepared['max_completion_tokens'])
                ? max(256, min(4096, (int) $schemaPrepared['max_completion_tokens']))
                : 4096;
            $response = $this->provider->complete(
                $settings->token(),
                $settings->model(),
                $messages,
                $schema,
                $maxCompletionTokens,
                ['allow_non_private_routing' => !empty($context['allow_non_private_routing'])]
            );
            if (empty($response['ok'])) {
                $base['error_code'] = (string) ($response['error_code'] ?? 'provider');
                $base['message'] = (string) ($response['message'] ?? 'OpenRouter could not complete the AI review chunk.');
                if ($base['error_code'] === 'policy' && isset($response['policy_category']) && is_string($response['policy_category'])) {
                    $base['policy_category'] = $response['policy_category'];
                }

                return $base;
            }

            $validated = method_exists($task, 'validateFor')
                ? call_user_func([$task, 'validateFor'], $response['data'] ?? null, $schemaPrepared)
                : $task->validate($response['data'] ?? null);
            if (empty($validated['ok'])) {
                $base['error_code'] = (string) ($validated['error_code'] ?? 'schema');
                $base['message'] = (string) ($validated['message'] ?? 'The selected model returned an invalid chunked review.');

                return $base;
            }
            $responses[] = isset($validated['data']) && is_array($validated['data']) ? $validated['data'] : [];
            $chunkUsage = isset($response['usage']) && is_array($response['usage']) ? $response['usage'] : [];
            foreach (array_keys($usage) as $usageKey) {
                $usage[$usageKey] += max(0, (int) ($chunkUsage[$usageKey] ?? 0));
            }
        }

        $merged = call_user_func([$task, 'mergeChunkResults'], $responses, $prepared);
        if (!is_array($merged) || empty($merged['ok'])) {
            $base['error_code'] = is_array($merged) ? (string) ($merged['error_code'] ?? 'schema') : 'schema';
            $base['message'] = is_array($merged) ? (string) ($merged['message'] ?? 'The selected model returned no complete chunked review.') : 'The selected model returned no complete chunked review.';

            return $base;
        }

        $base['ok'] = true;
        $base['data'] = isset($merged['data']) && is_array($merged['data']) ? $merged['data'] : [];
        $base['usage'] = $usage;

        return $base;
    }
}
