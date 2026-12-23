<?php

declare(strict_types=1);

namespace ShieldX\Core;

use ShieldX\Support\Json;

defined('ABSPATH') || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Signed add-on packages are verified directly from their private plugin directory before execution.
final class AddonPackageVerifier
{
    private const SIGNATURE_FILE = 'shieldx-signature.json';
    private const MAX_SIGNATURE_BYTES = 2097152;
    private const MAX_PACKAGE_FILES = 10000;
    private const MAX_LEGACY_PACKAGE_BYTES = 268435456;

    /** @var string */
    private $publicKey;

    /** @var array<string,array<string,string>|false> */
    private $verifiedPackages = [];

    /** @var string */
    private $lastError = '';

    public function __construct(string $publicKey)
    {
        $this->publicKey = trim($publicKey);
    }

    public static function fromWordPress(): self
    {
        $key = '';
        $path = defined('SHIELDX_PLUGIN_DIR')
            ? rtrim((string) SHIELDX_PLUGIN_DIR, '/\\') . '/resources/addon-package-signing-public.pem'
            : dirname(__DIR__, 2) . '/resources/addon-package-signing-public.pem';
        if (is_file($path) && is_readable($path) && !is_link($path)) {
            $contents = file_get_contents($path);
            $key = is_string($contents) ? trim($contents) : '';
        }
        if (defined('SHIELDX_ADDON_SIGNING_PUBLIC_KEY')) {
            $configured = trim((string) SHIELDX_ADDON_SIGNING_PUBLIC_KEY);
            if ($configured !== '') {
                $key = $configured;
            }
        }

        return new self($key);
    }

    public function lastError(): string
    {
        return $this->lastError;
    }

    public function verifyFile(string $packageDir, string $file): bool
    {
        return $this->checkFile($packageDir, $file, null);
    }

    /** Match a stable scan digest against a signed file list without walking legacy packages. */
    public function matchesScannedHash(string $packageDir, string $file, string $hash): bool
    {
        return $this->checkFile($packageDir, $file, $hash);
    }

    private function checkFile(string $packageDir, string $file, ?string $scanHash): bool
    {
        $this->lastError = '';
        $packageReal = realpath($packageDir);
        $fileReal = realpath($file);
        if (
            !is_string($packageReal)
            || !is_dir($packageReal)
            || !is_readable($packageReal)
            || is_link($packageDir)
            || !is_string($fileReal)
            || !is_file($fileReal)
            || !is_readable($fileReal)
            || is_link($file)
        ) {
            return $this->fail('package_path_invalid');
        }

        $package = rtrim(str_replace('\\', '/', $packageReal), '/');
        $target = str_replace('\\', '/', $fileReal);
        if ($package === '' || strpos($target, $package . '/') !== 0) {
            return $this->fail('package_file_outside_root');
        }

        $id = basename($package);
        if (preg_match('/^[a-z0-9][a-z0-9_-]{1,80}$/', $id) !== 1) {
            return $this->fail('package_id_invalid');
        }

        $relative = substr($target, strlen($package) + 1);
        if (!is_string($relative) || !$this->validRelativePath($relative)) {
            return $this->fail('package_file_path_invalid');
        }

        $cacheKey = ($scanHash === null ? 'full:' : 'indexed:') . $package;
        if (!array_key_exists($cacheKey, $this->verifiedPackages)) {
            $this->verifiedPackages[$cacheKey] = $this->verifyPackage($package, $id, $scanHash === null);
        }
        $entries = $this->verifiedPackages[$cacheKey];
        if (!is_array($entries)) {
            return false;
        }

        $entryName = $id . '/' . $relative;
        $expected = (string) ($entries[$entryName] ?? '');
        if ($expected === '') {
            return $this->fail('package_file_not_signed');
        }
        $actual = $scanHash ?? hash_file('sha256', $fileReal);
        if (!is_string($actual) || !hash_equals($expected, strtolower($actual))) {
            return $this->fail('package_file_hash_mismatch');
        }

        return true;
    }

    /** @return array<string,string>|false */
    private function verifyPackage(string $package, string $id, bool $allowLegacy)
    {
        if ($this->publicKey === '' || !function_exists('openssl_verify')) {
            $this->fail('package_signing_key_unavailable');
            return false;
        }

        $signaturePath = $package . '/' . self::SIGNATURE_FILE;
        $bytes = is_file($signaturePath) && !is_link($signaturePath) ? filesize($signaturePath) : false;
        if (!is_int($bytes) || $bytes < 32 || $bytes > self::MAX_SIGNATURE_BYTES || !is_readable($signaturePath)) {
            $this->fail('package_signature_missing');
            return false;
        }
        $raw = file_get_contents($signaturePath);
        $metadata = is_string($raw) ? Json::decodeArray($raw, self::MAX_SIGNATURE_BYTES) : null;
        if (!is_array($metadata) || (string) ($metadata['algorithm'] ?? '') !== 'sha256-rsa') {
            $this->fail('package_signature_invalid');
            return false;
        }

        $expectedPayloadHash = strtolower(trim((string) ($metadata['payload_sha256'] ?? '')));
        $signature = base64_decode((string) ($metadata['signature'] ?? ''), true);
        if (preg_match('/^[a-f0-9]{64}$/', $expectedPayloadHash) !== 1 || !is_string($signature) || $signature === '') {
            $this->fail('package_signature_invalid');
            return false;
        }

        $entries = isset($metadata['files'])
            ? $this->normalizeSignedEntries($metadata['files'], $id)
            : ($allowLegacy ? $this->legacyPackageEntries($package, $id) : false);
        if (!is_array($entries) || !isset($entries[$id . '/addon.php'])) {
            $this->fail('package_manifest_invalid');
            return false;
        }

        $payloadHash = self::payloadHash($entries);
        if (!hash_equals($expectedPayloadHash, $payloadHash)) {
            $this->fail('package_payload_hash_mismatch');
            return false;
        }

        $parsedKey = openssl_pkey_get_public($this->publicKey);
        if ($parsedKey === false || openssl_verify($payloadHash, $signature, $parsedKey, OPENSSL_ALGO_SHA256) !== 1) {
            $this->fail('package_signature_verification_failed');
            return false;
        }

        return $entries;
    }

    /**
     * @param mixed $files
     * @return array<string,string>|false
     */
    private function normalizeSignedEntries($files, string $id)
    {
        if (!is_array($files) || count($files) < 1 || count($files) > self::MAX_PACKAGE_FILES) {
            return false;
        }

        $entries = [];
        foreach ($files as $name => $hash) {
            if (!is_string($name) || !is_string($hash) || strpos($name, $id . '/') !== 0) {
                return false;
            }
            $relative = substr($name, strlen($id) + 1);
            $hash = strtolower(trim($hash));
            if (
                !is_string($relative)
                || !$this->validRelativePath($relative)
                || $relative === self::SIGNATURE_FILE
                || preg_match('/^[a-f0-9]{64}$/', $hash) !== 1
            ) {
                return false;
            }
            $entries[$id . '/' . $relative] = $hash;
        }
        ksort($entries, SORT_STRING);

        return $entries;
    }

    /** @return array<string,string>|false */
    private function legacyPackageEntries(string $package, string $id)
    {
        $entries = [];
        $totalBytes = 0;
        try {
            $iterator = new \RecursiveIteratorIterator(
                new \RecursiveDirectoryIterator($package, \FilesystemIterator::SKIP_DOTS),
                \RecursiveIteratorIterator::LEAVES_ONLY
            );
            foreach ($iterator as $fileInfo) {
                if (!$fileInfo instanceof \SplFileInfo || !$fileInfo->isFile()) {
                    continue;
                }
                if ($fileInfo->isLink() || count($entries) >= self::MAX_PACKAGE_FILES) {
                    return false;
                }
                $path = str_replace('\\', '/', $fileInfo->getPathname());
                $relative = ltrim(substr($path, strlen($package)), '/');
                if ($relative === self::SIGNATURE_FILE) {
                    continue;
                }
                if (!$this->validRelativePath($relative)) {
                    return false;
                }
                $size = $fileInfo->getSize();
                $totalBytes += max(0, (int) $size);
                if ($totalBytes > self::MAX_LEGACY_PACKAGE_BYTES) {
                    return false;
                }
                $hash = hash_file('sha256', $fileInfo->getPathname());
                if (!is_string($hash) || $hash === '') {
                    return false;
                }
                $entries[$id . '/' . $relative] = strtolower($hash);
            }
        } catch (\Throwable $error) {
            return false;
        }
        ksort($entries, SORT_STRING);

        return $entries;
    }

    /** @param array<string,string> $entries */
    private static function payloadHash(array $entries): string
    {
        ksort($entries, SORT_STRING);
        $manifest = '';
        foreach ($entries as $name => $hash) {
            $manifest .= $name . "\0" . $hash . "\n";
        }

        return hash('sha256', $manifest);
    }

    private function validRelativePath(string $relative): bool
    {
        if (
            $relative === ''
            || $relative[0] === '/'
            || strpos($relative, '\\') !== false
            || strpos($relative, '//') !== false
            || strpos($relative, ':') !== false
            || preg_match('/[\x00-\x1F\x7F]/', $relative) === 1
        ) {
            return false;
        }

        foreach (explode('/', $relative) as $part) {
            if ($part === '' || $part === '.' || $part === '..') {
                return false;
            }
        }

        return true;
    }

    private function fail(string $error): bool
    {
        $this->lastError = $error;

        return false;
    }
}
