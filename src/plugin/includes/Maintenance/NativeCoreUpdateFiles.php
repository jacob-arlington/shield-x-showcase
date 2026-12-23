<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fclose,WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Read local core candidates through bounded, seekable streams to validate the exact update scope.

/** Enumerate affected core updater paths without materializing the site tree in memory. */
final class NativeCoreUpdateFiles
{
    private const BLOCK_BYTES = 65536;
    private const GENERICONS_MARKER = '<title>Genericons</title>';

    private $distribution;
    private $root;
    private $plan;
    private $removed;

    public function __construct(string $distribution, string $root, array $plan)
    {
        $this->distribution = $distribution;
        $this->root = $root;
        $this->plan = $plan;
        $this->removed = array_fill_keys($plan['remove'], true);
    }

    /** Advance one filesystem operation and return a record when a path is affected. */
    public function step(array $cursor): array
    {
        $cursor += ['phase' => 'copy', 'tree' => 0, 'trail' => []];
        $phase = $cursor['phase'];
        if ($phase === 'completed') {
            return ['cursor' => $cursor, 'path' => null];
        }
        $tree = $this->plan[$phase][$cursor['tree']] ?? null;
        if ($tree === null) {
            $cursor = ['phase' => ['copy' => 'remove', 'remove' => 'genericons', 'genericons' => 'completed'][$phase], 'tree' => 0, 'trail' => []];
            return ['cursor' => $cursor, 'path' => null];
        }
        if ($cursor['trail'] === []) {
            $cursor['trail'][] = ['suffix' => ''];
        }
        $depth = count($cursor['trail']) - 1;
        $node = &$cursor['trail'][$depth];
        $copy = $phase === 'copy';
        $target = ($copy ? $tree['target'] : $tree) . $node['suffix'];
        $source = $copy ? $tree['source'] . $node['suffix'] : null;
        $at = $copy ? PackageUpdateBackup::safePath($this->distribution, $source) : PackageUpdateBackup::safePath($this->root, $target);
        $identity = self::identity(PackageUpdateBackup::entry($at));
        if (isset($node['identity']) && $node['identity'] !== $identity) {
            throw new \RuntimeException('A directory or file changed during core update scope enumeration.');
        }
        $record = null;
        $pop = false;
        if ($identity === null || ($copy && $this->isRemoved($target))) {
            if ($identity === null && $copy) {
                throw new \RuntimeException('A staged core update path disappeared.');
            }
            $pop = true;
        } elseif (($identity['mode'] & 0170000) === 0040000) {
            if (isset($node['offset'])) {
                $pop = !$this->nextDirectoryEntry($cursor['trail'], $depth, $at, $phase);
            } else {
                $node['identity'] = $identity;
                $node['offset'] = 0;
                $current = $copy ? PackageUpdateBackup::entry(PackageUpdateBackup::safePath($this->root, $target)) : $identity;
                if ($copy && $current !== null && ($current['mode'] & 0170000) !== 0040000) {
                    throw new \RuntimeException('A core update directory would overlap an installed file.');
                }
                if ($phase === 'remove' || ($copy && $current === null && !$this->copiedByPackage($target, $cursor['tree'] + 1))) {
                    $record = ['target' => $target, 'source' => $source, 'kind' => 'directory'];
                }
            }
        } elseif ($copy && $this->copiedByPackage($target, $cursor['tree'] + 1)) {
            $pop = true;
        } else {
            $result = $this->file($phase, $target, $source, $at, $identity, $node);
            $record = $result['path'];
            $pop = $result['done'];
        }
        unset($node);
        if ($pop) {
            array_pop($cursor['trail']);
            if ($cursor['trail'] === []) {
                $cursor['tree']++;
            }
        }
        return ['cursor' => $cursor, 'path' => $record];
    }

    private function nextDirectoryEntry(array &$trail, int $depth, string $directory, string $phase): bool
    {
        $node = &$trail[$depth];
        $entries = new \DirectoryIterator($directory);
        try {
            $entries->seek($node['offset']);
        } catch (\OutOfBoundsException $pastEnd) {
            return false;
        }
        if (!$entries->valid()) {
            return false;
        }
        $node['offset']++;
        if (!$entries->isDot()) {
            $name = $entries->getFilename();
            if ($phase !== 'genericons' || ($name === 'example.html' || ($name[0] !== '.' && $entries->isDir()
                && strpos($entries->getPathname(), 'node_modules') === false))) {
                $trail[] = ['suffix' => $node['suffix'] . '/' . $name];
            }
        }
        return true;
    }

    private function file(string $phase, string $target, ?string $source, string $at, array $identity, array &$node): array
    {
        $record = ['target' => $target, 'source' => $source, 'kind' => 'file'];
        if ($phase === 'remove') {
            return ['done' => true, 'path' => $record];
        }
        if ($phase === 'copy') {
            $old = PackageUpdateBackup::entry(PackageUpdateBackup::safePath($this->root, $target));
            if ($old !== null && ($old['mode'] & 0170000) !== 0100000) {
                throw new \RuntimeException('A selected core file would overlap an installed directory.');
            }
            if (!$this->canBeGenericons($target)) {
                return ['done' => true, 'path' => $record];
            }
        } elseif (!$this->canBeGenericons($target) || $this->isRemoved($target) || $this->copiedByPackage($target)) {
            return ['done' => true, 'path' => null];
        }
        $found = $this->testGenericons($at, $identity, $node);
        if ($found === null) {
            return ['done' => false, 'path' => null];
        }
        if ($found) {
            $record['source'] = null;
        }
        return ['done' => true, 'path' => $found || $phase === 'copy' ? $record : null];
    }

    private function canBeGenericons(string $relative): bool
    {
        if (basename($relative) !== 'example.html') {
            return false;
        }
        foreach ($this->plan['genericons'] as $root) {
            if (strpos($relative, $root . '/') === 0) {
                $suffix = substr($relative, strlen($root) + 1);
                if (strpos('/' . $suffix, '/.') === false
                    && (dirname($suffix) === '.' || strpos($this->root . '/' . dirname($relative), 'node_modules') === false)) {
                    return true;
                }
            }
        }
        return false;
    }

    /** null means another bounded read is needed to find the native marker. */
    private function testGenericons(string $path, array $identity, array &$node): ?bool
    {
        $node['identity'] = $identity;
        $offset = $node['read'] ?? 0;
        $length = min(self::BLOCK_BYTES, $identity['size'] - $offset);
        if ($length <= 0) {
            return false;
        }
        $handle = @fopen($path, 'rb');
        if (!is_resource($handle)) {
            throw new \RuntimeException('A file considered for WordPress Genericons cleanup could not be read.');
        }
        try {
            if (self::identity(fstat($handle)) !== $identity || fseek($handle, $offset) !== 0) {
                throw new \RuntimeException('A Genericons candidate changed while its scope was being checked.');
            }
            $bytes = fread($handle, $length);
            if (!is_string($bytes) || strlen($bytes) !== $length || self::identity(fstat($handle)) !== $identity) {
                throw new \RuntimeException('A Genericons candidate could not be completely verified.');
            }
        } finally {
            fclose($handle);
        }
        $tail = base64_decode($node['tail'] ?? '', true);
        $combined = (is_string($tail) ? $tail : '') . $bytes;
        if (strpos($combined, self::GENERICONS_MARKER) !== false) {
            return true;
        }
        $node['read'] = $offset + $length;
        $node['tail'] = base64_encode(substr($combined, 1 - strlen(self::GENERICONS_MARKER)));
        return $node['read'] < $identity['size'] ? null : false;
    }

    private function isRemoved(string $target): bool
    {
        for ($path = $target; $path !== '.'; $path = dirname($path)) {
            if (isset($this->removed[$path])) {
                return true;
            }
        }
        return false;
    }

    private function copiedByPackage(string $target, int $start = 0): bool
    {
        foreach (array_slice($this->plan['copy'], $start) as $tree) {
            if ($target === $tree['target'] || strpos($target, $tree['target'] . '/') === 0) {
                $from = $tree['source'] . substr($target, strlen($tree['target']));
                if (PackageUpdateBackup::entry(PackageUpdateBackup::safePath($this->distribution, $from)) !== null) {
                    return true;
                }
            }
        }
        return false;
    }

    /** @param mixed $stat */
    private static function identity($stat): ?array
    {
        return is_array($stat) ? array_intersect_key($stat, array_flip(['dev', 'ino', 'mode', 'size', 'mtime', 'ctime'])) : null;
    }
}
