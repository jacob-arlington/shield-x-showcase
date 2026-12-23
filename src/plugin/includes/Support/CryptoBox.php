<?php

declare(strict_types=1);

namespace ShieldX\Support;

defined('ABSPATH') || exit;

final class CryptoBox
{
    public const PREFIX_V2 = 'enc:v2:';
    public const PREFIX_V3 = 'enc:v3:';

    private const CIPHER = 'aes-256-gcm';
    private const NONCE_BYTES = 12;
    private const TAG_BYTES = 16;

    public static function isAvailable(): bool
    {
        return function_exists('openssl_encrypt')
            && function_exists('openssl_decrypt')
            && in_array(self::CIPHER, array_map('strtolower', openssl_get_cipher_methods()), true);
    }

    public static function isV2(string $stored): bool
    {
        return strpos(trim($stored), self::PREFIX_V2) === 0;
    }

    public static function isV3(string $stored): bool
    {
        return strpos(trim($stored), self::PREFIX_V3) === 0;
    }

    public static function isProtected(string $stored): bool
    {
        return self::isV2($stored) || self::isV3($stored);
    }

    public static function protect(string $plaintext, string $key, string $context = ''): string
    {
        if ($plaintext === '' || !self::isAvailable()) {
            return '';
        }

        $prefix = self::PREFIX_V2;
        $encryptionKey = self::normalizeKey($key);
        $aad = '';
        if ($context !== '') {
            $context = self::normalizeContext($context);
            if ($context === '') {
                return '';
            }
            $prefix = self::PREFIX_V3;
            $aad = self::additionalAuthenticatedData($context);
            $encryptionKey = self::contextKey($encryptionKey, $aad);
        }

        try {
            $nonce = random_bytes(self::NONCE_BYTES);
            $tag = '';
            $ciphertext = openssl_encrypt($plaintext, self::CIPHER, $encryptionKey, OPENSSL_RAW_DATA, $nonce, $tag, $aad, self::TAG_BYTES);
        } catch (\Throwable $error) {
            return '';
        }

        if (!is_string($ciphertext) || $ciphertext === '' || strlen($tag) !== self::TAG_BYTES) {
            return '';
        }

        return $prefix . base64_encode($nonce) . ':' . base64_encode($tag) . ':' . base64_encode($ciphertext);
    }

    public static function reveal(string $stored, string $key, string $context = ''): string
    {
        $stored = trim($stored);
        $isV3 = self::isV3($stored);
        if ((!$isV3 && !self::isV2($stored)) || !self::isAvailable()) {
            return '';
        }

        $prefix = $isV3 ? self::PREFIX_V3 : self::PREFIX_V2;
        $encryptionKey = self::normalizeKey($key);
        $aad = '';
        if ($isV3) {
            $context = self::normalizeContext($context);
            if ($context === '') {
                return '';
            }
            $aad = self::additionalAuthenticatedData($context);
            $encryptionKey = self::contextKey($encryptionKey, $aad);
        }

        $payload = substr($stored, strlen($prefix));
        $parts = explode(':', $payload);
        if (count($parts) !== 3) {
            return '';
        }

        $nonce = base64_decode($parts[0], true);
        $tag = base64_decode($parts[1], true);
        $ciphertext = base64_decode($parts[2], true);
        if (
            !is_string($nonce)
            || strlen($nonce) !== self::NONCE_BYTES
            || !is_string($tag)
            || strlen($tag) !== self::TAG_BYTES
            || !is_string($ciphertext)
            || $ciphertext === ''
        ) {
            return '';
        }

        try {
            $plaintext = openssl_decrypt($ciphertext, self::CIPHER, $encryptionKey, OPENSSL_RAW_DATA, $nonce, $tag, $aad);
        } catch (\Throwable $error) {
            return '';
        }

        return is_string($plaintext) ? $plaintext : '';
    }

    private static function normalizeKey(string $key): string
    {
        return hash('sha256', $key, true);
    }

    private static function normalizeContext(string $context): string
    {
        $context = trim($context);

        return preg_match('/^[a-z0-9][a-z0-9:._\/-]{1,127}$/', $context) === 1 ? $context : '';
    }

    private static function additionalAuthenticatedData(string $context): string
    {
        return 'shieldx-cryptobox-v3|' . $context;
    }

    private static function contextKey(string $normalizedKey, string $aad): string
    {
        return hash_hmac('sha256', $aad, $normalizedKey, true);
    }
}
