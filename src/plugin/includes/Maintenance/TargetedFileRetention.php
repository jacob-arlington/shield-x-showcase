<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

use ShieldX\Storage\FileStorage;

defined('ABSPATH') || exit;

/** Excludes targeted file receipts from legacy bulk deletion paths. */
final class TargetedFileRetention
{
    public static function overlapsProtectedStorage(FileStorage $storage, string $existingPath): bool
    {
        $base = realpath($storage->baseDir());
        $candidate = realpath($existingPath);
        if (!is_string($base) || !is_string($candidate)) {
            return true;
        }
        $parentPath = $base . '/restore-points';
        if (is_link($parentPath)) {
            return true;
        }
        $parent = realpath($parentPath);
        if (!is_string($parent)) {
            $parent = $parentPath;
        }
        $normalize = static function (string $path): string {
            $path = rtrim(str_replace('\\', '/', $path), '/');
            return DIRECTORY_SEPARATOR === '\\' ? strtolower($path) : $path;
        };
        $protected = $normalize($parent) . '/targeted-files';
        $candidate = $normalize($candidate);
        return $candidate === $protected || strpos($candidate, $protected . '/') === 0
            || strpos($protected, $candidate . '/') === 0;
    }
}
