<?php

declare(strict_types=1);

namespace ShieldX\Support;

defined('ABSPATH') || exit;

/** Fail closed unless private storage is demonstrably outside the served root. */
final class PrivateStoragePath
{
    public static function assertOutsideServedRoot(string $path, string $documentRoot = '', string $wordpressRoot = ''): void
    {
        if ($documentRoot === '' && isset($_SERVER['DOCUMENT_ROOT']) && is_string($_SERVER['DOCUMENT_ROOT'])) {
            // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- This host path is canonicalized by realpath before it is used for a directory boundary check.
            $documentRoot = $_SERVER['DOCUMENT_ROOT'];
        }
        $root = $documentRoot !== '' ? realpath($documentRoot) : false;
        $target = realpath($path);
        if (!is_string($root) || !is_dir($root) || !is_string($target) || !is_dir($target) || is_link($path)) {
            throw new \RuntimeException('Private storage or the served document root cannot be verified.');
        }
        $root = rtrim(str_replace('\\', '/', $root), '/');
        $target = rtrim(str_replace('\\', '/', $target), '/');
        if (DIRECTORY_SEPARATOR === '\\') {
            $root = strtolower($root);
            $target = strtolower($target);
        }
        if ($root === '' || $target === '' || $target === $root || strpos($target . '/', $root . '/') === 0) {
            throw new \RuntimeException('Private storage must be outside the served document root.');
        }
        if ($wordpressRoot === '' && defined('ABSPATH')) {
            $wordpressRoot = (string) constant('ABSPATH');
        }
        if ($wordpressRoot !== '') {
            $siteRoot = realpath($wordpressRoot);
            if (!is_string($siteRoot) || !is_dir($siteRoot)) {
                throw new \RuntimeException('The WordPress root cannot be verified.');
            }
            $siteRoot = rtrim(str_replace('\\', '/', $siteRoot), '/');
            if (DIRECTORY_SEPARATOR === '\\') {
                $siteRoot = strtolower($siteRoot);
            }
            if ($siteRoot === '' || $target === $siteRoot || strpos($target . '/', $siteRoot . '/') === 0) {
                throw new \RuntimeException('Private storage must be outside the WordPress root.');
            }
        }
    }
}
