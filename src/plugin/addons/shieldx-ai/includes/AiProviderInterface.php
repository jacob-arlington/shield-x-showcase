<?php

declare(strict_types=1);

namespace ShieldXAI;

defined('ABSPATH') || exit;

interface AiProviderInterface
{
    public function id(): string;

    /**
     * @return array<string,mixed>
     */
    public function testKey(string $apiKey): array;

    /**
     * @return array<string,mixed>
     */
    public function models(string $apiKey): array;

    /**
     * @param array<int,array<string,string>> $messages
     * @param array<string,mixed> $schema
     * @return array<string,mixed>
     */
    public function complete(string $apiKey, string $model, array $messages, array $schema, int $maxCompletionTokens = 4096, array $options = []): array;
}
