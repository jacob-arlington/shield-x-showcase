<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/** Field-level undo for one option row, including existence and autoload changes. */
final class SetupOptionDiff
{
    public static function capture(?array $before, ?array $after): array
    {
        $beforeValue = self::decode($before);
        $afterValue = self::decode($after);
        if ($before === null && $afterValue === ['settings' => []]) {
            $beforeValue = $afterValue;
        }
        return [
            'before_exists' => $before !== null,
            'after_exists' => $after !== null,
            'fields' => SetupFieldDiff::capture($beforeValue, $afterValue),
            'autoload' => self::autoloadChange($before['autoload'] ?? null, $after['autoload'] ?? null),
        ];
    }

    public static function autoloadChange(?string $before, ?string $after): ?array
    {
        return $before === $after ? null : ['before' => $before, 'after' => $after];
    }

    public static function fieldNames(array $scope): array
    {
        $names = [];
        foreach ($scope['fields'] as $field) {
            $path = $field['path'];
            $names[] = $path[0] === 'settings' && count($path) > 1 ? implode('.', array_slice($path, 1)) : 'option value';
        }
        if ($scope['before_exists'] !== $scope['after_exists']) {
            $names[] = 'option existence';
        }
        if ($scope['autoload'] !== null) {
            $names[] = 'autoload';
        }
        return array_values(array_unique($names));
    }

    public static function restore(?array $current, array $scope): ?array
    {
        if (($current !== null) !== $scope['after_exists']) {
            throw new \RuntimeException('An affected setup option was added or removed after the backup.');
        }
        $previous = SetupFieldDiff::restore(self::decode($current), $scope['fields']);
        $autoload = $current['autoload'] ?? null;
        if (!$scope['before_exists'] && ($previous === [] || $previous === ['settings' => []])) {
            if ($autoload !== ($scope['autoload']['after'] ?? null)) {
                throw new \RuntimeException('Autoload for the new setup option changed after the backup.');
            }
            return null;
        }
        if ($scope['before_exists'] && $scope['autoload'] !== null) {
            if ($autoload !== $scope['autoload']['after']) {
                throw new \RuntimeException('Autoload for an affected setup option changed after the backup.');
            }
            $autoload = $scope['autoload']['before'];
        }
        if (!is_string($autoload) || count($previous) !== 1) {
            throw new \RuntimeException('The setup option backup is incomplete.');
        }
        return [
            'value' => array_key_exists('settings', $previous) ? base64_encode(serialize($previous['settings'])) : $previous['bytes'],
            'autoload' => $autoload,
        ];
    }

    private static function decode(?array $row): array
    {
        if ($row === null) {
            return [];
        }
        $bytes = base64_decode($row['value'], true);
        if (!is_string($bytes)) {
            throw new \RuntimeException('The setup option bytes are invalid.');
        }
        if (strncmp($bytes, 'a:', 2) === 0) {
            $settings = @unserialize($bytes, ['allowed_classes' => false]);
            if (is_array($settings) && serialize($settings) === $bytes) {
                return ['settings' => $settings];
            }
        }
        return ['bytes' => $row['value']];
    }
}
