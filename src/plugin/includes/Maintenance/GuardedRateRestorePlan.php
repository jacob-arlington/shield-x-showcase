<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Security\RateLimitSettings;

defined('ABSPATH') || exit;

/** Computes one conflict-checked, field-scoped restoration without changing WordPress. */
final class GuardedRateRestorePlan
{
    /** @param array<string,mixed> $receipt @param array<string,mixed> $current @return array{desired_raw:?string} */
    public static function build(array $receipt, array $current): array
    {
        $id = $receipt['restore_id'] ?? '';
        $redo = is_array($receipt['redo_for'] ?? null);
        if (!is_string($id) || preg_match('/^target-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1
            || ($receipt['status'] ?? '') !== 'sealed' || !is_array($receipt['targets'] ?? null) || $receipt['targets'] === []
            || !is_bool($current['exists'] ?? null) || (!$redo && !$current['exists'])
            || ($current['exists'] && (!is_string($current['raw'] ?? null) || !is_string($current['autoload'] ?? null)
                || strlen($current['raw']) > 2097152))
            || (!$current['exists'] && (($current['raw'] ?? null) !== null || ($current['autoload'] ?? null) !== null))) {
            throw new \RuntimeException('The targeted restore state is unavailable.');
        }
        $value = $current['exists'] ? @unserialize($current['raw'], ['allowed_classes' => false]) : [];
        if (!is_array($value) || !self::safeValue($value, 0)) {
            throw new \RuntimeException('The stored rate settings cannot be safely restored.');
        }
        $markers = $value[RateLimitSettings::TARGETED_FIELD_REVISIONS] ?? ($redo ? [] : null);
        if (!is_array($markers)) {
            throw new \RuntimeException('The rate settings recovery markers are unavailable.');
        }
        $beforeExists = null;
        foreach ($receipt['targets'] as $target) {
            if (!is_array($target) || ($target['option'] ?? '') !== RateLimitSettings::OPTION_NAME
                || !is_array($target['path'] ?? null) || $target['path'] === []
                || !is_bool($target['option_before_exists'] ?? null) || !is_array($target['missing_parents'] ?? null)
                || !is_array($target['before'] ?? null) || !is_array($target['after'] ?? null)
                || ($beforeExists !== null && $beforeExists !== $target['option_before_exists'])) {
                throw new \RuntimeException('The targeted restore scope is invalid.');
            }
            $beforeExists = $target['option_before_exists'];
            $path = $target['path'];
            $key = RateLimitSettings::targetedFieldKey($path);
            if ((!$redo && ($markers[$key] ?? null) !== $id) || self::field($value, $path) !== $target['after']) {
                throw new \RuntimeException('Rate settings changed after this backup. Review them before restoring.');
            }
            self::setField($value, $path, $target['before'], $redo);
            unset($markers[$key]);
        }
        foreach ($receipt['targets'] as $target) {
            foreach (array_reverse($target['missing_parents']) as $parent) {
                if (!is_array($parent) || $parent === [] || count($parent) >= count($target['path'])
                    || array_slice($target['path'], 0, count($parent)) !== $parent) {
                    throw new \RuntimeException('The targeted restore parent scope is invalid.');
                }
                if (self::field($value, $parent) === ['exists' => true, 'value' => []]) {
                    self::setField($value, $parent, ['exists' => false]);
                }
            }
        }
        if ($markers === []) {
            unset($value[RateLimitSettings::TARGETED_FIELD_REVISIONS]);
        } else {
            $value[RateLimitSettings::TARGETED_FIELD_REVISIONS] = $markers;
        }
        return ['desired_raw' => $beforeExists === false && $value === [] ? null : serialize($value)];
    }

    /** @param mixed $value */
    private static function safeValue($value, int $depth): bool
    {
        if ($depth > 32 || is_object($value) || is_resource($value)) { return false; }
        if (is_array($value)) {
            foreach ($value as $item) {
                if (!self::safeValue($item, $depth + 1)) { return false; }
            }
        }
        return true;
    }

    /** @param array<string,mixed> $value @param array<int,string> $path @return array<string,mixed> */
    private static function field(array $value, array $path): array
    {
        $part = $value;
        foreach ($path as $key) {
            if (!is_string($key) || !is_array($part) || !array_key_exists($key, $part)) { return ['exists' => false]; }
            $part = $part[$key];
        }
        return ['exists' => true, 'value' => $part];
    }

    /** @param array<string,mixed> $value @param array<int,string> $path @param array<string,mixed> $state */
    private static function setField(array &$value, array $path, array $state, bool $allowMissingParents = false): void
    {
        if (!is_bool($state['exists'] ?? null) || ($state['exists'] && !array_key_exists('value', $state))) {
            throw new \RuntimeException('The targeted restore field state is invalid.');
        }
        $node =& $value;
        foreach (array_slice($path, 0, -1) as $key) {
            if (is_string($key) && $allowMissingParents && !array_key_exists($key, $node) && !empty($state['exists'])) {
                $node[$key] = [];
            }
            if (!is_string($key) || !isset($node[$key]) || !is_array($node[$key])) {
                throw new \RuntimeException('The targeted restore field parent changed.');
            }
            $node =& $node[$key];
        }
        $key = end($path);
        if (!is_string($key)) { throw new \RuntimeException('The targeted restore field path is invalid.'); }
        if ($state['exists']) { $node[$key] = $state['value']; } else { unset($node[$key]); }
    }
}
