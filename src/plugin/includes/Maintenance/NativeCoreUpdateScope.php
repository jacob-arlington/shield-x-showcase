<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/** Identify the file operations made by WordPress's core updater. */
final class NativeCoreUpdateScope
{
    private const UPDATER = 'wp-admin/includes/update-core.php';
    private const VERSION = 'wp-includes/version.php';
    private const MAX_METADATA_BYTES = 524288;

    public static function fromWordPress(string $distribution, ?array $runtime = null): array
    {
        $runtime = $runtime ?? self::runtime();
        return self::plan($distribution, $runtime['root'], $runtime['version'], $runtime['layout'], $runtime['loaded']);
    }

    public static function runtime(): array
    {
        global $wp_filesystem, $wp_version, $wp_theme_directories;
        if (!is_object($wp_filesystem) || get_class($wp_filesystem) !== 'WP_Filesystem_Direct') {
            throw new \RuntimeException('The core updater filesystem could not be verified.');
        }
        $root = rtrim(str_replace('\\', '/', ABSPATH), '/');
        $relative = static function (string $path) use ($root): string {
            $path = rtrim(str_replace('\\', '/', $path), '/');
            if (strpos($path, $root . '/') !== 0) {
                throw new \RuntimeException('A core update destination is outside WordPress.');
            }
            return substr($path, strlen($root) + 1);
        };
        $loaded = null;
        if (function_exists('update_core')) {
            $function = new \ReflectionFunction('update_core');
            if (realpath((string) $function->getFileName()) !== realpath($root . '/' . self::UPDATER)) {
                throw new \RuntimeException('The running core update implementation could not be verified.');
            }
            $loaded = ['old' => $GLOBALS['_old_files'] ?? null, 'requests' => $GLOBALS['_old_requests_files'] ?? null,
                'bundled' => $GLOBALS['_new_bundled_files'] ?? null];
        }
        return ['root' => $root, 'version' => (string) $wp_version, 'loaded' => $loaded, 'layout' => [
            'content' => $relative(WP_CONTENT_DIR), 'plugins' => $relative((string) $wp_filesystem->wp_plugins_dir()),
            'themes' => $relative((string) $wp_filesystem->wp_themes_dir()), 'languages' => $relative(WP_LANG_DIR),
            'theme_scan' => array_map($relative, $wp_theme_directories),
            'skip_bundled' => defined('CORE_UPGRADE_SKIP_NEW_BUNDLED') && CORE_UPGRADE_SKIP_NEW_BUNDLED,
        ]];
    }

    /** @return array{version:string,copy:array,remove:array,genericons:array} */
    public static function plan(string $distribution, string $root, string $installedVersion, array $layout, ?array $loadedLists = null): array
    {
        $versionTokens = self::assignment(self::metadata($distribution, self::VERSION), '$wp_version');
        $version = self::literal(count($versionTokens) === 1 ? $versionTokens[0] : null);
        if (preg_match('/^[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[A-Za-z0-9.-]+)?$/D', $version) !== 1
            || preg_match('/^[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[A-Za-z0-9.-]+)?$/D', $installedVersion) !== 1) {
            throw new \RuntimeException('The core update versions could not be verified.');
        }
        $updater = self::metadata($distribution, self::UPDATER);
        $lists = $loadedLists ?? self::updaterLists($updater);
        if (!is_array($lists['old'] ?? null) || !is_array($lists['requests'] ?? null) || !is_array($lists['bundled'] ?? null)) {
            throw new \RuntimeException('The running core updater provided an invalid list of affected paths.');
        }
        $development = strpos($installedVersion . $version, '-') !== false;
        $copy = [];
        foreach (new \FilesystemIterator($distribution, \FilesystemIterator::SKIP_DOTS) as $entry) {
            $name = $entry->getFilename();
            if ($name === 'wp-content') {
                continue;
            }
            self::corePath($name, true);
            $copy[] = self::tree($distribution, $root, $name, $name);
        }

        $languages = PackageUpdateBackup::safePath($distribution, 'wp-content/languages');
        if (PackageUpdateBackup::entry($languages) !== null) {
            if (!is_dir($languages)) {
                throw new \RuntimeException('The core language package has an unexpected structure.');
            }
            $languageDirectory = $layout['languages'];
            if ($languageDirectory === 'wp-includes/languages' && !is_dir(PackageUpdateBackup::safePath($root, $languageDirectory))) {
                $languageDirectory = $layout['content'] . '/languages';
            }
            $copy[] = self::tree($distribution, $root, 'wp-content/languages', $languageDirectory);
        }
        if (empty($layout['skip_bundled'])) {
            foreach ($lists['bundled'] as $bundle => $introduced) {
                if (!is_string($bundle) || !is_string($introduced)
                    || preg_match('~^(plugins|themes)/([a-zA-Z0-9][a-zA-Z0-9._-]*)(/?)$~D', $bundle, $matches) !== 1
                    || preg_match('/^[0-9]+\.[0-9]+(?:\.[0-9]+)?$/D', $introduced) !== 1) {
                    throw new \RuntimeException('A bundled core upgrade path could not be verified.');
                }
                if (!$development && version_compare($introduced, $installedVersion, '<=')) {
                    continue;
                }
                $from = 'wp-content/' . rtrim($bundle, '/');
                $sourcePath = PackageUpdateBackup::safePath($distribution, $from);
                if (PackageUpdateBackup::entry($sourcePath) === null) {
                    continue;
                }
                $directory = $matches[3] === '/';
                if (is_dir($sourcePath) !== $directory) {
                    throw new \RuntimeException('A bundled core upgrade item has an unexpected structure.');
                }
                $to = $layout[$matches[1]] . '/' . $matches[2];
                $target = PackageUpdateBackup::safePath($root, $to);
                if (!$development && ($directory ? is_dir($target) : file_exists($target))) {
                    continue;
                }
                $copy[] = self::tree($distribution, $root, $from, $to);
            }
        }

        $removals = [];
        foreach (array_merge($lists['old'], $lists['requests']) as $obsolete) {
            $path = is_string($obsolete) ? rtrim($obsolete, '/') : '';
            self::corePath($path, false);
            $removals[$path] = true;
        }
        // WordPress 3.5 could leave an empty default theme before bundled files are copied.
        if ($installedVersion === '3.5') {
            throw new \RuntimeException('The running core version uses an unsupported theme migration during updates.');
        }
        usort($copy, static function (array $left, array $right): int {
            return strcmp($left['target'], $right['target']);
        });
        ksort($removals, SORT_STRING);
        $genericons = array_values(array_unique(array_merge([$layout['plugins']], $layout['theme_scan'])));
        sort($genericons, SORT_STRING);
        foreach ($genericons as $directory) {
            PackageUpdateBackup::safePath($root, $directory);
        }
        $standaloneRemovals = [];
        foreach (array_keys($removals) as $path) {
            for ($parent = dirname($path); $parent !== '.' && !isset($removals[$parent]); $parent = dirname($parent)) {
                // A listed parent already covers the whole subtree.
            }
            if ($parent === '.') {
                $standaloneRemovals[] = $path;
            }
        }
        return ['version' => $version, 'copy' => $copy, 'remove' => $standaloneRemovals, 'genericons' => $genericons];
    }

    /** @return array{old:array,requests:array,bundled:array} */
    public static function updaterLists(string $php): array
    {
        return [
            'old' => self::literalArray(self::assignment($php, '$_old_files')),
            'requests' => self::literalArray(self::assignment($php, '$_old_requests_files')),
            'bundled' => self::literalArray(self::assignment($php, '$_new_bundled_files')),
        ];
    }

    private static function tree(string $distribution, string $root, string $source, string $target): array
    {
        $from = PackageUpdateBackup::safePath($distribution, $source);
        $to = PackageUpdateBackup::safePath($root, $target);
        $incoming = PackageUpdateBackup::entry($from);
        $installed = PackageUpdateBackup::entry($to);
        if ($incoming === null || ($installed !== null && ($installed['mode'] & 0170000) !== ($incoming['mode'] & 0170000))) {
            throw new \RuntimeException('A selected core upgrade path has an unexpected installed type.');
        }
        return ['source' => $source, 'target' => $target];
    }

    private static function corePath(string $path, bool $top): void
    {
        $first = explode('/', $path)[0];
        if ($path === '' || strpos($path, '//') !== false || preg_match('~^[a-zA-Z0-9][a-zA-Z0-9._/-]*$~D', $path) !== 1
            || preg_match('~(?:^|/)\.{1,2}(?:/|$)~D', $path) === 1
            || in_array($first, ['wp-content', 'wp-config.php', 'wp-config-docker.php'], true)
            || ($top && !in_array($first, ['index.php', 'license.txt', 'readme.html', 'xmlrpc.php', 'wp-admin', 'wp-includes'], true)
                && preg_match('/^wp-[a-z0-9-]+\.php$/D', $first) !== 1)) {
            throw new \RuntimeException('The distribution includes a file outside the expected core update paths.');
        }
    }

    private static function metadata(string $distribution, string $relative): string
    {
        $path = PackageUpdateBackup::safePath($distribution, $relative);
        $size = is_file($path) && !is_link($path) ? filesize($path) : false;
        $php = is_int($size) && $size > 0 && $size <= self::MAX_METADATA_BYTES ? file_get_contents($path) : false;
        if (!is_string($php) || strlen($php) !== $size) {
            throw new \RuntimeException('The core package metadata is missing or cannot be read.');
        }
        return $php;
    }

    private static function assignment(string $php, string $name): array
    {
        $tokens = array_values(array_filter(token_get_all($php), static function ($token): bool {
            return !is_array($token) || !in_array($token[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true);
        }));
        for ($index = 0, $length = count($tokens) - 2; $index < $length; $index++) {
            $token = $tokens[$index];
            if (is_array($token) && $token[0] === T_VARIABLE && $token[1] === $name && $tokens[$index + 1] === '=') {
                $end = $index + 2;
                while ($end < count($tokens) && $tokens[$end] !== ';') {
                    $end++;
                }
                if ($end < count($tokens)) {
                    return array_slice($tokens, $index + 2, $end - $index - 2);
                }
                break;
            }
        }
        throw new \RuntimeException('The WordPress updater metadata could not be identified.');
    }

    private static function literalArray(array $tokens): array
    {
        if (($tokens[0][0] ?? null) === T_ARRAY && ($tokens[1] ?? null) === '(' && end($tokens) === ')') {
            $tokens = array_slice($tokens, 2, -1);
        } elseif (($tokens[0] ?? null) === '[' && end($tokens) === ']') {
            $tokens = array_slice($tokens, 1, -1);
        } else {
            throw new \RuntimeException('A WordPress update list is not a static array.');
        }
        $values = [];
        for ($i = 0, $length = count($tokens); $i < $length; $i++) {
            $value = self::literal($tokens[$i]);
            if (is_array($tokens[$i + 1] ?? null) && $tokens[$i + 1][0] === T_DOUBLE_ARROW) {
                $values[$value] = self::literal($tokens[$i + 2] ?? null);
                $i += 2;
            } else {
                $values[] = $value;
            }
            if ($i + 1 < $length && $tokens[++$i] !== ',') {
                throw new \RuntimeException('A WordPress update list contains an unsupported expression.');
            }
        }
        return $values;
    }

    private static function literal($token): string
    {
        if (!is_array($token) || $token[0] !== T_CONSTANT_ENCAPSED_STRING
            || preg_match('~^([\'\"])([a-zA-Z0-9._/-]+)\\1$~D', $token[1], $match) !== 1) {
            throw new \RuntimeException('A WordPress updater metadata value is not a supported literal.');
        }
        return $match[2];
    }
}
