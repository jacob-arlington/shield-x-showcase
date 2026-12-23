<?php

declare(strict_types=1);

namespace ShieldX\Core;

defined('ABSPATH') || exit;

/** Experimental read-only update scope. Never use this partial plan to authorize a change. */
final class UpdateTargetPlanner
{
    /** @var string */
    private $pluginRoot;
    /** @var callable */
    private $themeRoot;

    public function __construct(string $pluginRoot, callable $themeRoot)
    {
        $this->pluginRoot = $pluginRoot;
        $this->themeRoot = $themeRoot;
    }

    /** @param array<string,mixed> $hookExtra @return array<string,mixed> */
    public function plan(array $hookExtra): array
    {
        if (!defined('SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS') || SHIELDX_EXPERIMENTAL_TARGETED_BACKUPS !== true) {
            return $this->unavailable('disabled', 'Experimental targeted update planning is disabled.');
        }
        return $this->installedTargets($hookExtra);
    }

    /** Identify installed update paths without approving an updater or its rollback. */
    public function installedTargets(array $hookExtra): array
    {
        $type = $hookExtra['type'] ?? null;
        $action = $hookExtra['action'] ?? null;
        if (!is_string($type) || !is_string($action) || !in_array(strtolower($action), ['update', 'upgrade'], true)) {
            return $this->unavailable('unsupported', 'The update operation or its target type is not known.');
        }
        $type = strtolower($type);
        if (!in_array($type, ['plugin', 'theme'], true)) {
            return $this->unavailable('unsupported', 'The hook does not identify a complete supported update target.');
        }
        $singular = $type;
        $plural = $type . 's';
        $other = $type === 'plugin' ? ['theme', 'themes'] : ['plugin', 'plugins'];
        if (isset($hookExtra[$other[0]]) || isset($hookExtra[$other[1]])) {
            return $this->unavailable('unsupported', 'The update metadata names conflicting target types.');
        }
        $items = [];
        foreach ([$singular, $plural] as $key) {
            if (!array_key_exists($key, $hookExtra)) {
                continue;
            }
            $value = $hookExtra[$key];
            if (is_string($value) && $key === $singular) {
                $items[] = $value;
            } elseif (is_array($value) && $key === $plural && $value !== [] && count($value) <= 100) {
                foreach ($value as $item) {
                    if (!is_string($item)) {
                        return $this->unavailable('unsupported', 'The update metadata contains an invalid target.');
                    }
                    $items[] = $item;
                }
            } else {
                return $this->unavailable('unsupported', 'The update metadata contains an invalid target.');
            }
        }
        if ($items === [] || count($items) > 100) {
            return $this->unavailable('unsupported', 'The update metadata does not specify a bounded target.');
        }
        $targets = [];
        foreach (array_unique($items) as $item) {
            $target = $this->target($type, $item);
            if ($target === null) {
                return $this->unavailable('unsupported', 'A target is missing, unsafe, or cannot be identified from the hook metadata.');
            }
            $targets[$target['path']] = $target;
        }
        return [
            'status' => 'partial', 'safe_to_apply' => false, 'targets' => array_values($targets),
            'database_migrations' => 'unsupported',
            'warnings' => [
                'The update package or hooks may change additional files; this is a review-only estimate.',
                'Third-party database migrations are outside this file scope.',
                'Paths must be revalidated and secured immediately before any future backup or write.',
            ],
        ];
    }

    /** @return array{path:string,kind:string}|null */
    private function target(string $type, string $item): ?array
    {
        $pluginEntry = null;
        if ($type === 'plugin') {
            if (preg_match('/\A([A-Za-z0-9_-][A-Za-z0-9._-]*\/)?[A-Za-z0-9_-][A-Za-z0-9._-]*\.php\z/iD', $item) !== 1) {
                return null;
            }
            $parts = explode('/', $item);
            $relative = $parts[0];
            $pluginEntry = $parts[1] ?? null;
            $kind = $pluginEntry === null ? 'file' : 'directory';
            $root = $this->pluginRoot;
        } else {
            if (preg_match('/\A[A-Za-z0-9_-][A-Za-z0-9._-]*\z/D', $item) !== 1) {
                return null;
            }
            $relative = $item;
            $kind = 'directory';
            $root = ($this->themeRoot)($item);
            if (!is_string($root)) {
                return null;
            }
        }
        if ($root === '' || is_link($root)) {
            return null;
        }
        $resolvedRoot = realpath($root);
        if (!is_string($resolvedRoot) || !is_dir($resolvedRoot)) {
            return null;
        }
        $path = $resolvedRoot . DIRECTORY_SEPARATOR . $relative;
        clearstatcache(true, $path);
        if (is_link($path) || ($kind === 'file' ? !is_file($path) : !is_dir($path))) {
            return null;
        }
        $resolved = realpath($path);
        if (!is_string($resolved) || dirname($resolved) !== $resolvedRoot) {
            return null;
        }
        if ($pluginEntry !== null) {
            $pluginFile = $resolved . DIRECTORY_SEPARATOR . $pluginEntry;
            clearstatcache(true, $pluginFile);
            $resolvedPluginFile = realpath($pluginFile);
            if (is_link($pluginFile) || !is_file($pluginFile) || !is_string($resolvedPluginFile)
                || dirname($resolvedPluginFile) !== $resolved) {
                return null;
            }
        }
        return ['path' => $resolved, 'kind' => $kind];
    }

    /** @return array<string,mixed> */
    private function unavailable(string $status, string $message): array
    {
        return ['status' => $status, 'safe_to_apply' => false, 'targets' => [], 'database_migrations' => 'unsupported', 'warnings' => [$message, 'Third-party database migrations are outside this file scope.']];
    }
}
