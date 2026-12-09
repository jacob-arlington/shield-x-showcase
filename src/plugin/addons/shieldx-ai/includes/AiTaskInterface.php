<?php

declare(strict_types=1);

namespace ShieldXAI;

defined('ABSPATH') || exit;

interface AiTaskInterface
{
    public function id(): string;

    public function version(): string;

    /**
     * @param array<string,mixed> $context
     * @return array<string,mixed>
     */
    public function prepare(array $context): array;

    /**
     * @return array<string,mixed>
     */
    public function responseSchema(): array;

    /**
     * @param array<string,mixed> $prepared
     * @return array<int,array<string,string>>
     */
    public function messages(array $prepared): array;

    /**
     * @param mixed $response
     * @return array<string,mixed>
     */
    public function validate($response): array;
}
