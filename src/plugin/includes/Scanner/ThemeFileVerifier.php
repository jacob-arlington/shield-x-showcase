<?php

declare(strict_types=1);

namespace ShieldX\Scanner;

defined('ABSPATH') || exit;

use ShieldX\Storage\FileStorage;
use ShieldX\Support\Json;
use ShieldX\Support\WordPressPaths;

final class ThemeFileVerifier
{
    /** @var FileStorage */
    private $storage;
    /** @var PluginFileVerifier */
    private $packages;
    /** @var array<string,string>|null */
    private $versions;
    /** @var callable|null */
    private $metadata;
    /** @var array<string,array<string,string>> */
    private $cached = [];

    /** @param array<string,string>|null $versions */
    public function __construct(FileStorage $storage, PluginFileVerifier $packages, ?array $versions = null, ?callable $metadata = null)
    {
        $this->storage = $storage;
        $this->packages = $packages;
        $this->versions = $versions;
        $this->metadata = $metadata;
    }

    public static function fromWordPress(): self
    {
        return new self(FileStorage::fromWordPress(), PluginFileVerifier::fromWordPress());
    }

    private function slug(string $path): string
    {
        if (!preg_match('~^wp-content/themes/([a-z0-9_-]+)/~D', WordPressPaths::corePath($path), $match)) {
            return '';
        }
        if ($this->versions === null) {
            $this->versions = [];
            foreach (function_exists('wp_get_themes') ? wp_get_themes() : [] as $slug => $theme) {
                if (!$theme->get('Template') && !$theme->errors()) {
                    $this->versions[$slug] = (string) $theme->get('Version');
                }
            }
        }
        return !empty($this->versions[$match[1]]) ? $match[1] : '';
    }

    private function manifest(string $slug): string
    {
        return $this->storage->sensitiveFile($this->storage->baseDir() . '/cache/wordpress-themes/' . $slug . '.manifest', true);
    }

    private function signature(string $slug, string $data): string
    {
        $salt = function_exists('wp_salt') ? (string) wp_salt('auth') : '';
        if ($salt === '') {
            throw new \RuntimeException('Theme verification key unavailable.');
        }
        return hash_hmac('sha256', implode('|', ['shieldx-theme', $this->storage->baseDir(), $slug, $this->versions[$slug], $data]), $salt);
    }

    /** @return array<string,string> */
    private function hashes(string $slug): array
    {
        if (!isset($this->cached[$slug])) {
            $this->cached[$slug] = [];
            $file = $this->manifest($slug);
            if (is_file($file) && !is_link($file)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Limit reads of the local signed manifest to the cache size cap.
                $raw = (string) file_get_contents($file, false, null, 0, 4194370);
                if (strlen($raw) <= 65 || $raw[64] !== "\n") {
                    return [];
                }
                $data = substr($raw, 65);
                if (strlen($raw) <= 4194369 && hash_equals($this->signature($slug, $data), substr($raw, 0, 64))) {
                    $this->cached[$slug] = Json::decodeArray($data, 4194304) ?? [];
                }
            }
        }
        return $this->cached[$slug];
    }

    public function downloadNeededFor(string $path): string
    {
        $slug = $this->slug($path);
        return $slug !== '' && !$this->hashes($slug) ? 'theme:' . $slug . ':' . $this->versions[$slug] : '';
    }

    public function refreshHashesFor(string $path): void
    {
        $slug = $this->slug($path);
        if ($slug === '') {
            return;
        }
        $version = $this->versions[$slug];
        if ($this->metadata) {
            $info = call_user_func($this->metadata, $slug);
        } else {
            $api = WordPressPaths::adminIncludesPath('theme.php');
            if (!function_exists('themes_api') && is_file($api)) {
                require_once $api;
            }
            if (!function_exists('themes_api')) {
                return;
            }
            $info = themes_api('theme_information', ['slug' => $slug, 'fields' => ['versions' => true]]);
        }
        if (!is_object($info) || ($info->slug ?? '') !== $slug) {
            return;
        }
        $versions = (array) ($info->versions ?? []);
        $url = $versions[$version] ?? (($info->version ?? '') === $version ? ($info->download_link ?? '') : '');
        if (!is_string($url) || $url === '') {
            return;
        }
        $hashes = $this->packages->themeHashes($slug, $version, $url);
        $data = wp_json_encode($hashes, JSON_UNESCAPED_SLASHES);
        if (!$hashes || !is_string($data) || strlen($data) > 4194304) {
            return;
        }
        $this->storage->ensure();
        $file = $this->manifest($slug);
        if ($file === '') {
            return;
        }
        $dir = dirname($file);
        if (is_link($dir) || (!is_dir($dir) && !wp_mkdir_p($dir))) {
            return;
        }
        $payload = $this->signature($slug, $data) . "\n" . $data;
        $tmp = FileStorage::temporaryFile($dir, $slug);
        if ($tmp !== null) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Verify the full byte count before publishing the signed manifest atomically.
            if (file_put_contents($tmp, $payload) === strlen($payload) && rename($tmp, $file)) {
                $this->cached[$slug] = $hashes;
            } else {
                wp_delete_file($tmp);
            }
        }
    }

    public function reviewChecksum(string $path, string $hash): string
    {
        $slug = $this->slug($path);
        if ($slug === '' || !preg_match('/^[a-f0-9]{64}$/Di', $hash)) {
            return 'unverified';
        }
        $hashes = $this->hashes($slug);
        $key = WordPressPaths::corePath($path);
        if (!isset($hashes[$key])) {
            return $hashes ? 'unexpected' : 'unverified';
        }
        return hash_equals($hashes[$key], strtolower($hash)) ? 'verified' : 'mismatch';
    }
}
