<?php

declare(strict_types=1);

namespace ShieldX\Security;

defined('ABSPATH') || exit;

/** Remove stale targeted-recovery provenance from a restored option value. */
final class RateLimitRecoveryMetadata
{
    public static function stripFromSerialized(string $raw, ?array $paths = null): string
    {
        $data = self::decodeWithMarkers($raw);
        if ($data === null) {
            return $raw;
        }
        $key = RateLimitSettings::TARGETED_FIELD_REVISIONS;
        if ($paths !== null) {
            if (!is_array($data[$key])) {
                throw new \RuntimeException('The restored rate settings recovery metadata is invalid.');
            }
            foreach ($paths as $path) {
                unset($data[$key][RateLimitSettings::targetedFieldKey($path)]);
            }
        }
        if ($paths === null || $data[$key] === []) {
            unset($data[$key]);
        }
        return serialize($data);
    }

    public static function hasMarkers(string $raw): bool
    {
        return self::decodeWithMarkers($raw) !== null;
    }

    /** @return array<mixed>|null */
    private static function decodeWithMarkers(string $raw): ?array
    {
        if (strpos($raw, RateLimitSettings::TARGETED_FIELD_REVISIONS) === false) {
            return null;
        }
        if (strlen($raw) > 16777216) {
            throw new \RuntimeException('The restored rate settings are too large to validate safely.');
        }
        $data = @unserialize($raw, ['allowed_classes' => false]);
        if ($data === false && $raw !== 'b:0;') {
            throw new \RuntimeException('The restored rate settings could not be validated safely.');
        }
        if (!is_array($data) || !array_key_exists(RateLimitSettings::TARGETED_FIELD_REVISIONS, $data)) {
            return null;
        }
        self::assertSafeValue($data, 0);
        if (serialize($data) !== $raw) {
            throw new \RuntimeException('The restored rate settings are not in a safe canonical format.');
        }
        return $data;
    }

    /** @param mixed $value */
    private static function assertSafeValue($value, int $depth): void
    {
        if ($depth > 32 || is_object($value) || is_resource($value)) {
            throw new \RuntimeException('The restored rate settings contain unsupported values.');
        }
        if (is_array($value)) {
            foreach ($value as $part) {
                self::assertSafeValue($part, $depth + 1);
            }
        }
    }
}
