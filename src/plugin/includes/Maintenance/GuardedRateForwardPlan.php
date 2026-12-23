<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Security\RateLimitSettings;

defined('ABSPATH') || exit;

/** Reconstruct a prepared field-scoped write without storing unrelated option values in the job. */
final class GuardedRateForwardPlan
{
    /** @param array<string,mixed> $receipt @param array<string,mixed> $current */
    public static function build(array $receipt, array $current): string
    {
        $id = $receipt['restore_id'] ?? '';
        if (!is_string($id) || preg_match('/^target-[0-9]{8}-[0-9]{6}-[a-f0-9]{32}$/D', $id) !== 1
            || ($receipt['status'] ?? '') !== 'prepared' || !is_array($receipt['targets'] ?? null) || $receipt['targets'] === []
            || !is_bool($current['exists'] ?? null)) {
            throw new \RuntimeException('The prepared rate change is invalid.');
        }
        if ($current['exists']) {
            if (!is_string($current['raw'] ?? null) || strlen($current['raw']) > 2097152 || !is_string($current['autoload'] ?? null)) {
                throw new \RuntimeException('The current rate settings are unavailable.');
            }
            $raw = @unserialize($current['raw'], ['allowed_classes' => false]);
            if (!is_array($raw) || !self::safeValue($raw, 0)) { throw new \RuntimeException('The current rate settings are invalid.'); }
        } else {
            if (($current['raw'] ?? null) !== null || ($current['autoload'] ?? null) !== null) {
                throw new \RuntimeException('The missing rate settings are invalid.');
            }
            $raw = [];
        }
        $markers = $raw[RateLimitSettings::TARGETED_FIELD_REVISIONS] ?? [];
        if (!is_array($markers)) { throw new \RuntimeException('The rate revision metadata is invalid.'); }
        foreach ($receipt['targets'] as $target) {
            if (!is_array($target) || ($target['option'] ?? '') !== RateLimitSettings::OPTION_NAME
                || ($target['option_before_exists'] ?? null) !== $current['exists'] || !is_array($target['path'] ?? null)
                || $target['path'] === [] || ($target['path'][0] ?? null) === RateLimitSettings::TARGETED_FIELD_REVISIONS
                || !is_array($target['before'] ?? null) || !is_array($target['after'] ?? null)
                || self::field($raw, $target['path']) !== $target['before']) {
                throw new \RuntimeException('Rate settings changed before the prepared save.');
            }
            self::setField($raw, $target['path'], $target['after']);
            $markers[RateLimitSettings::targetedFieldKey($target['path'])] = $id;
        }
        $raw[RateLimitSettings::TARGETED_FIELD_REVISIONS] = $markers;
        return serialize($raw);
    }

    /** @param mixed $value */
    private static function safeValue($value, int $depth): bool
    {
        if ($depth > 32 || is_object($value) || is_resource($value)) { return false; }
        if (is_array($value)) { foreach ($value as $item) { if (!self::safeValue($item, $depth + 1)) { return false; } } }
        return true;
    }

    /** @param array<string,mixed> $data @param array<int,string> $path @return array<string,mixed> */
    private static function field(array $data, array $path): array
    {
        $value = $data;
        foreach ($path as $key) {
            if (!is_string($key) || !is_array($value) || !array_key_exists($key, $value)) { return ['exists' => false]; }
            $value = $value[$key];
        }
        return ['exists' => true, 'value' => $value];
    }

    /** @param array<string,mixed> $data @param array<int,string> $path @param array<string,mixed> $state */
    private static function setField(array &$data, array $path, array $state): void
    {
        if (!is_bool($state['exists'] ?? null) || ($state['exists'] && !array_key_exists('value', $state))) {
            throw new \RuntimeException('The prepared rate field is invalid.');
        }
        $key = array_shift($path);
        if (!is_string($key)) { throw new \RuntimeException('The prepared rate field path is invalid.'); }
        if ($path === []) {
            if ($state['exists']) { $data[$key] = $state['value']; } else { unset($data[$key]); }
            return;
        }
        if (!array_key_exists($key, $data)) {
            if (!$state['exists']) { return; }
            $data[$key] = [];
        }
        if (!is_array($data[$key])) { throw new \RuntimeException('The prepared rate field parent changed.'); }
        self::setField($data[$key], $path, $state);
    }
}
