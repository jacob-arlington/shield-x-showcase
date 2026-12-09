<?php

declare(strict_types=1);

namespace ShieldXAI;

defined('ABSPATH') || exit;

final class AiTaskRegistry
{
    /** @var array<string,AiTaskInterface> */
    private $tasks = [];

    public function register(AiTaskInterface $task): void
    {
        $this->tasks[$task->id()] = $task;
    }

    public function task(string $id): ?AiTaskInterface
    {
        return isset($this->tasks[$id]) ? $this->tasks[$id] : null;
    }
}
