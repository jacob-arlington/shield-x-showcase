<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Security\RateLimitOptionStore;
use ShieldX\Security\RateLimitSettings;

defined('ABSPATH') || exit;

/** Project and restore only the option fields owned by the operation. */
final class ScopedOptionChange
{
    /** @return array{name:string,before:?array,after:array,scope:array}|null */
    public static function plan(string $name, array $expected, array $desired, callable $normalize, array $required = [], ?string $autoload = null): ?array
    {
        if ($expected === $desired && $autoload === null) {
            return null;
        }
        $row = self::read($name);
        $raw = self::decode($row);
        if ($normalize($raw) !== $expected) {
            throw new \RuntimeException('The stored settings changed before the save.');
        }

        $updated = self::project($raw, SetupFieldDiff::capture($expected, $desired)) + $required;
        // A missing or ignored field can follow another field. Store it when that would change its value.
        foreach ($normalize($updated) as $field => $value) {
            if (array_key_exists($field, $desired) && $value !== $desired[$field] && !is_array($value) && !is_array($desired[$field])) {
                $updated[$field] = $desired[$field];
            }
        }
        if ($normalize($updated) !== $desired) {
            throw new \RuntimeException('The requested changes could not be projected onto the stored settings.');
        }
        $changes = SetupFieldDiff::capture($raw, $updated);
        $autoloadChange = $autoload === null ? null : SetupOptionDiff::autoloadChange($row['autoload'] ?? null, $autoload);
        if ($changes === [] && $autoloadChange === null) {
            return null;
        }
        $scope = ['row_existed' => $row !== null, 'fields' => $changes];
        if ($autoloadChange !== null) {
            $scope['autoload'] = $autoloadChange;
        }
        return [
            'name' => $name,
            'before' => $row,
            'after' => self::encode($updated, $autoload ?? $row['autoload'] ?? 'no'),
            'scope' => $scope,
        ];
    }

    public static function apply(array $plan): void
    {
        self::swap($plan['name'], $plan['before'], $plan['after'], $plan['scope']['autoload']['after'] ?? null);
    }

    public static function planRate(array $current, array $desired): ?array
    {
        $normalize = static function (array $settings): array {
            return (new RateLimitSettings($settings))->all();
        };
        return self::plan(RateLimitSettings::OPTION_NAME, $current, $normalize($desired), $normalize);
    }

    /** Rebuild a delayed write from its saved fields and the latest unrelated values. */
    public static function planPrepared(string $name, array $scope): array
    {
        $row = self::read($name);
        $raw = self::decode($row);
        if (!self::fieldsMatch($raw, $scope, 'before') || ($row === null && $scope['row_existed'])
            || !self::autoloadMatches($row, $scope, 'before')) {
            throw new \RuntimeException('The affected settings changed while their backup was pending.');
        }
        $updated = self::project($raw, $scope['fields'], true);
        return [
            'name' => $name, 'before' => $row, 'after' => self::encode($updated, $scope['autoload']['after'] ?? $row['autoload'] ?? 'no'),
            'scope' => $scope, 'values' => $updated,
        ];
    }

    /** Read the current raw fields without the WordPress options cache. */
    public static function currentValues(string $name): array
    {
        return self::decode(self::read($name));
    }

    /** @return string[] */
    public static function paths(array $scope): array
    {
        $paths = array_map(static function (array $change): string {
            return implode('.', $change['path']);
        }, $scope['fields']);
        if (isset($scope['autoload'])) {
            $paths[] = 'autoload';
        }
        return $paths;
    }

    public static function matches(string $name, array $scope, string $side): bool
    {
        $row = self::read($name);
        if ($row === null && ($side === 'after' || $scope['row_existed'])) {
            return false;
        }
        return self::fieldsMatch(self::decode($row), $scope, $side) && self::autoloadMatches($row, $scope, $side);
    }

    /** Apply a previously backed-up rate change, or confirm this exact job already applied it. */
    public static function applyPreparedRate(array $scope, string $revision): bool
    {
        $name = RateLimitSettings::OPTION_NAME;
        $row = self::read($name);
        $raw = self::decode($row);
        $markers = self::rateMarkers($raw);
        $keys = array_map(static function (array $change): string {
            return RateLimitSettings::targetedFieldKey($change['path']);
        }, $scope['fields']);
        if ($keys === []) {
            throw new \RuntimeException('The rate settings backup has no changed fields.');
        }
        $owned = $revision === '' ? [] : array_intersect($keys, array_keys($markers, $revision, true));
        if ($owned !== [] || !self::fieldsMatch($raw, $scope, 'before') || ($row === null && $scope['row_existed'])) {
            if (count($owned) === count($keys) && self::fieldsMatch($raw, $scope, 'after')) {
                return false;
            }
            throw new \RuntimeException('The affected rate settings changed while their backup was pending.');
        }
        $updated = self::project($raw, $scope['fields'], true);
        foreach ($keys as $key) {
            if ($revision === '') {
                unset($markers[$key]);
            } else {
                $markers[$key] = $revision;
            }
        }
        if ($markers === []) {
            unset($updated[RateLimitSettings::TARGETED_FIELD_REVISIONS]);
        } else {
            $updated[RateLimitSettings::TARGETED_FIELD_REVISIONS] = $markers;
        }
        self::swap($name, $row, self::encode($updated, $row['autoload'] ?? 'no'));
        return true;
    }

    private static function fieldsMatch(array $raw, array $scope, string $side): bool
    {
        foreach ($scope['fields'] as $change) {
            $found = true;
            $value = $raw;
            foreach ($change['path'] as $part) {
                if (!is_array($value) || !array_key_exists($part, $value)) {
                    $found = false;
                    break;
                }
                $value = $value[$part];
            }
            if ($found !== $change[$side]['exists'] || ($found && $value !== $change[$side]['value'])) {
                return false;
            }
        }
        return true;
    }

    private static function autoloadMatches(?array $row, array $scope, string $side): bool
    {
        return !isset($scope['autoload']) || $scope['autoload'][$side] === ($row['autoload'] ?? null);
    }

    public static function restore(string $name, array $scope, bool $preflight = false, string $rateRevision = ''): void
    {
        $row = self::read($name);
        if ($row === null) {
            throw new \RuntimeException('The affected settings were removed after the backup.');
        }
        if (!self::autoloadMatches($row, $scope, 'after')) {
            throw new \RuntimeException('The affected settings autoload changed after the backup.');
        }
        $raw = self::decode($row);
        $updated = SetupFieldDiff::restore($raw, $scope['fields']);
        if ($name === RateLimitSettings::OPTION_NAME && $rateRevision !== '') {
            $markers = self::rateMarkers($raw);
            foreach ($scope['fields'] as $change) {
                $key = RateLimitSettings::targetedFieldKey($change['path']);
                if (($markers[$key] ?? '') !== $rateRevision) {
                    throw new \RuntimeException('The affected rate settings were changed by a later save.');
                }
                unset($markers[$key]);
            }
            if ($markers === []) {
                unset($updated[RateLimitSettings::TARGETED_FIELD_REVISIONS]);
            } else {
                $updated[RateLimitSettings::TARGETED_FIELD_REVISIONS] = $markers;
            }
        }
        if (!$preflight) {
            $autoload = $scope['autoload']['before'] ?? null;
            $previous = !$scope['row_existed'] && $updated === [] ? null : self::encode($updated, $autoload ?? $row['autoload']);
            self::swap($name, $row, $previous, $autoload);
        }
    }

    private static function project(array $updated, array $changes, bool $guardParents = false): array
    {
        foreach ($changes as $change) {
            $path = $change['path'];
            $key = array_pop($path);
            $parent =& $updated;
            foreach ($path as $part) {
                if (!isset($parent[$part]) || !is_array($parent[$part])) {
                    if ($guardParents && array_key_exists($part, $parent)) {
                        throw new \RuntimeException('A settings group changed while its backup was pending.');
                    }
                    $parent[$part] = [];
                }
                $parent =& $parent[$part];
            }
            if ($change['after']['exists']) {
                $parent[$key] = $change['after']['value'];
            } else {
                unset($parent[$key]);
            }
            unset($parent);
        }
        return $updated;
    }

    private static function rateMarkers(array $raw): array
    {
        $markers = $raw[RateLimitSettings::TARGETED_FIELD_REVISIONS] ?? [];
        if (!is_array($markers)) {
            throw new \RuntimeException('The rate settings recovery metadata is invalid.');
        }
        return $markers;
    }

    private static function read(string $name): ?array
    {
        return SetupDatabaseSnapshot::fromWordPress()->captureOptions([$name])[$name];
    }

    private static function swap(string $name, ?array $before, ?array $after, ?string $autoload = null): void
    {
        $expected = [
            'exists' => $before !== null,
            'value' => $before === null ? null : self::decode($before),
            'raw' => $before === null ? null : base64_decode($before['value'], true),
            'autoload' => $before['autoload'] ?? null,
        ];
        $desired = ['exists' => $after !== null, 'value' => $after === null ? null : self::decode($after)];
        if ($after !== null && $autoload !== null) {
            $desired['autoload'] = $autoload;
        }
        if (!RateLimitOptionStore::compareAndSwap($expected, $desired, $name)) {
            throw new \RuntimeException('The affected settings changed while they were being saved.');
        }
    }

    /** @return array<string,mixed> */
    private static function decode(?array $row): array
    {
        if ($row === null) {
            return [];
        }
        $bytes = base64_decode($row['value'], true);
        if (!is_string($bytes) || strlen($bytes) > 1048576) {
            throw new \RuntimeException('The stored settings cannot be decoded safely.');
        }
        $value = @unserialize($bytes, ['allowed_classes' => false]);
        if (!is_array($value)) {
            throw new \RuntimeException('The stored settings are invalid.');
        }
        return $value;
    }

    private static function encode(array $settings, string $autoload): array
    {
        return ['value' => base64_encode(serialize($settings)), 'autoload' => $autoload];
    }
}
