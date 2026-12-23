<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/** Pure changed-field projection; callers must still coordinate writes and provenance. */
final class SetupFieldDiff
{
    /** @param array<mixed> $before @param array<mixed> $after @return array<int,array<string,mixed>> */
    public static function capture(array $before, array $after): array
    {
        $budget = 0;
        self::validate($before, 0, $budget);
        self::validate($after, 0, $budget);
        $changes = [];
        self::walk($before, $after, [], [], $changes);
        return $changes;
    }

    /** @param array<mixed> $current @param array<int,array<string,mixed>> $changes @return array<mixed> */
    public static function restore(array $current, array $changes): array
    {
        $budget = 0;
        self::validate($current, 0, $budget);
        if (count($changes) > 4096) {
            throw new \RuntimeException('The setup field scope is too large.');
        }
        $updated = $current;
        $createdParents = [];
        foreach ($changes as $change) {
            if (!is_array($change) || !is_array($change['path'] ?? null) || $change['path'] === []
                || count($change['path']) > 32 || !is_array($change['before'] ?? null) || !is_array($change['after'] ?? null)
                || !is_array($change['missing_parents'] ?? null)) {
                throw new \RuntimeException('The setup field receipt is invalid.');
            }
            self::validateState($change['before']);
            self::validateState($change['after']);
            foreach ($change['missing_parents'] as $parent) {
                if (!is_array($parent) || $parent === [] || count($parent) >= count($change['path'])
                    || array_slice($change['path'], 0, count($parent)) !== $parent) {
                    throw new \RuntimeException('The setup field parent receipt is invalid.');
                }
                $createdParents[serialize($parent)] = $parent;
            }
            $node =& $updated;
            $path = $change['path'];
            $last = array_pop($path);
            foreach ($path as $key) {
                if ((!is_string($key) && !is_int($key)) || !array_key_exists($key, $node) || !is_array($node[$key])) {
                    throw new \RuntimeException('A setup field parent changed after the backup.');
                }
                $node =& $node[$key];
            }
            if (!is_string($last) && !is_int($last)) {
                throw new \RuntimeException('The setup field path is invalid.');
            }
            $exists = array_key_exists($last, $node);
            if ($exists !== $change['after']['exists'] || ($exists && $node[$last] !== $change['after']['value'])) {
                throw new \RuntimeException('A setup field changed after the backup.');
            }
            if ($change['before']['exists']) {
                $node[$last] = $change['before']['value'];
            } else {
                unset($node[$last]);
            }
            unset($node);
        }
        uasort($createdParents, static function (array $a, array $b): int { return count($b) <=> count($a); });
        foreach ($createdParents as $parent) {
            $node =& $updated;
            $last = array_pop($parent);
            foreach ($parent as $key) {
                if (!is_array($node) || !array_key_exists($key, $node) || !is_array($node[$key])) {
                    unset($node);
                    continue 2;
                }
                $node =& $node[$key];
            }
            if (is_array($node) && array_key_exists($last, $node) && $node[$last] === []) {
                unset($node[$last]);
            }
            unset($node);
        }
        return $updated;
    }

    private static function walk(array $before, array $after, array $path, array $missingParents, array &$changes): void
    {
        $keys = array_keys($before);
        foreach ($after as $key => $_) {
            if (!array_key_exists($key, $before)) {
                $keys[] = $key;
            }
        }
        foreach ($keys as $key) {
            $oldExists = array_key_exists($key, $before);
            $newExists = array_key_exists($key, $after);
            $old = $oldExists ? $before[$key] : null;
            $new = $newExists ? $after[$key] : null;
            if ($oldExists === $newExists && $old === $new) {
                continue;
            }
            $next = array_merge($path, [$key]);
            if ($oldExists && $newExists && is_array($old) && is_array($new)
                && self::isMap($old) && self::isMap($new)) {
                self::walk($old, $new, $next, $missingParents, $changes);
            } elseif (!$oldExists && $newExists && is_array($new) && $new !== [] && self::isMap($new)) {
                self::walk([], $new, $next, array_merge($missingParents, [$next]), $changes);
            } else {
                $changes[] = ['path' => $next, 'before' => self::state($oldExists, $old), 'after' => self::state($newExists, $new),
                    'missing_parents' => $missingParents];
                if (count($changes) > 4096) {
                    throw new \RuntimeException('The setup field scope is too large.');
                }
            }
        }
    }

    private static function isMap(array $value): bool
    {
        return $value === [] || array_keys($value) !== range(0, count($value) - 1);
    }

    private static function state(bool $exists, $value): array
    {
        return $exists ? ['exists' => true, 'value' => $value] : ['exists' => false];
    }

    private static function validateState(array $state): void
    {
        if (!isset($state['exists']) || !is_bool($state['exists'])
            || ($state['exists'] && (!array_key_exists('value', $state) || count($state) !== 2))
            || (!$state['exists'] && count($state) !== 1)) {
            throw new \RuntimeException('The setup field state is invalid.');
        }
        if ($state['exists']) {
            $budget = 0;
            self::validate($state['value'], 0, $budget);
        }
    }

    private static function validate($value, int $depth, int &$budget): void
    {
        $budget += is_string($value) ? strlen($value) + 1 : 1;
        if ($budget > 8388608) {
            throw new \RuntimeException('The setup setting scope exceeds the bounded processing limit.');
        }
        if ($depth > 32 || is_object($value) || is_resource($value)) {
            throw new \RuntimeException('The setup setting contains unsupported values.');
        }
        if (is_string($value) && strlen($value) > 1048576) {
            throw new \RuntimeException('The setup setting contains an oversized value.');
        }
        if (is_array($value)) {
            if (count($value) > 4096) {
                throw new \RuntimeException('The setup setting contains too many fields.');
            }
            foreach ($value as $key => $item) {
                self::validate($key, $depth + 1, $budget);
                self::validate($item, $depth + 1, $budget);
            }
        }
    }
}
