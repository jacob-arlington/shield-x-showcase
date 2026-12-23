<?php
namespace ShieldX\Maintenance;

use ShieldX\Storage\FileStorage;
use ShieldX\Storage\ResumableJobStore;
use ShieldX\Support\CryptoBox;

defined('ABSPATH') || exit;

/** Private resumable job state and independently authenticated, site-bound parts. */
final class CleanupVault
{
    private $store;
    private $storage;
    private $key;
    private $site;
    private $lock;

    public function __construct()
    {
        global $wpdb;
        $this->storage = FileStorage::fromWordPress();
        $this->storage->ensure();
        $this->key = wp_salt('auth');
        $this->site = hash('sha256', $wpdb->prefix . '|' . get_current_blog_id() . '|' . home_url('/'));
        if (!$this->key || $this->storage->isExposed() || $this->storage->isInsideWebRoot() || !$this->storage->isWritable()) {
            throw new \RuntimeException('storage');
        }
        $this->store = new ResumableJobStore($this->storage);
        $this->lock = self::reserve($this->storage, true);
        if (!$this->lock) {
            throw new \RuntimeException('busy');
        }
    }

    /** Resource lifetime scopes the reservation to the enclosing operation. */
    public static function reserve(FileStorage $storage, bool $exclusive = false)
    {
        if (!is_dir($storage->baseDir())) {
            $storage->ensure();
        }
        $path = $storage->baseDir() . '/database-maintenance.lock';
        if (is_link($path)) {
            return false;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- local advisory lock
        $handle = fopen($path, 'c');
        return $handle && flock($handle, ($exclusive ? LOCK_EX : LOCK_SH) | LOCK_NB) ? $handle : false;
    }

    public function start(array $state): array
    {
        $id = bin2hex(random_bytes(16));
        $state['site'] = $this->site;
        if (!$this->store->start('cleanup', $id, $state)) {
            throw new \RuntimeException('storage');
        }
        return $this->read($id);
    }

    public function read(string $id): array
    {
        $state = preg_match('/^[a-f0-9]{32}$/D', $id) ? $this->store->read('cleanup', $id) : null;
        if (!$state || ($state['site'] ?? '') !== $this->site) {
            throw new \RuntimeException('session');
        }
        return $state;
    }

    public function save(array $state): void
    {
        if (!$this->store->checkpoint('cleanup', $state['job_id'], $state)) {
            throw new \RuntimeException('storage');
        }
    }

    private function directory(string $id): string
    {
        $base = rtrim($this->storage->baseDir(), '/\\');
        $path = $base . '/jobs-v2/cleanup/' . hash('sha256', $id);
        if (!is_dir($path) || is_link($path) || is_link(dirname($path)) || is_link(dirname(dirname($path)))) {
            throw new \RuntimeException('storage');
        }
        return $path;
    }

    private function context(string $id, string $part): string
    {
        if (!preg_match('/^[a-z]+-[0-9]+$/D', $part)) {
            throw new \RuntimeException('archive');
        }
        return 'cleanup:' . hash('sha256', "$this->site|$id|$part");
    }

    public function capacity(array $selection): array
    {
        $free = function_exists('disk_free_space') ? disk_free_space($this->storage->baseDir()) : false;
        // Allow for base64 in both the snapshot and envelope, row headers and packet overhead.
        $estimate = 1048576;
        foreach ($selection as $group => $stats) {
            $estimate += $group === 'transients' ? 768 * $stats['count'] :
                2 * $stats['bytes'] + 4096 * $stats['count'];
        }
        return ['estimate'=>$estimate, 'free'=>is_numeric($free) ? $free : null,
            'low'=>is_numeric($free) && $free < $estimate];
    }

    public function put(string $id, string $part, array $rows): void
    {
        $context = $this->context($id, $part);
        $path = $this->directory($id) . '/' . $part;
        $json = wp_json_encode($rows, JSON_UNESCAPED_SLASHES);
        if (!$json) {
            throw new \RuntimeException('archive');
        }
        $blob = CryptoBox::protect($json, $this->key, $context);
        if (!CryptoBox::isV3($blob)) {
            throw new \RuntimeException('encryption');
        }
        $space = function_exists('disk_free_space') ? disk_free_space(dirname($path)) : false;
        if (is_numeric($space) && $space < strlen($blob) + 1048576) {
            throw new \RuntimeException('storage');
        }
        $tmp = $path . '.' . bin2hex(random_bytes(8));
        try {
            if (file_put_contents($tmp, $blob, LOCK_EX) !== strlen($blob) ||
                // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Private, same-directory atomic replacement must never fall back to a partial copy.
                !rename($tmp, $path) || $this->get($id, $part) !== $rows) {
                throw new \RuntimeException('archive');
            }
        } finally {
            if (is_file($tmp)) {
                wp_delete_file($tmp);
            }
        }
    }

    public function get(string $id, string $part): array
    {
        $context = $this->context($id, $part);
        $path = $this->directory($id) . '/' . $part;
        if (is_link($path) || !is_file($path)) {
            throw new \RuntimeException('missing');
        }
        $blob = file_get_contents($path);
        $rows = is_string($blob) && CryptoBox::isV3($blob) ? \ShieldX\Support\Json::decodeArrayRaw(CryptoBox::reveal($blob, $this->key, $context), 0) : null;
        if (!is_array($rows)) {
            throw new \RuntimeException('archive');
        }
        return $rows;
    }

    public function expire(string $id): bool
    {
        $dir = $this->directory($id);
        $count = 0;
        foreach (new \DirectoryIterator($dir) as $file) {
            if ($file->isDot() || $file->isLink() || !$file->isFile() ||
                !preg_match('/^[a-z]+-[0-9]+(?:\.[a-f0-9]{16})?$/D', $file->getFilename())) {
                continue;
            }
            wp_delete_file($file->getPathname());
            if (++$count >= 250 || is_file($file->getPathname())) {
                return false;
            }
        }
        $path = $dir . '/state.json';
        if ($path && is_file($path)) {
            wp_delete_file($path);
        }
        return !is_file($path);
    }
}
