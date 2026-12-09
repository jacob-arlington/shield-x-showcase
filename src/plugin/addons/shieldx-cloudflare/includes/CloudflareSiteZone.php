<?php

declare(strict_types=1);

namespace ShieldXCloudflare;

defined('ABSPATH') || exit;

/**
 * Limits Cloudflare operations to the most-specific zone covering this site.
 */
final class CloudflareSiteZone
{
    /**
     * @param array<int,array<string,mixed>> $zones
     * @return array<int,array<string,mixed>>
     */
    public static function currentSiteZones(array $zones): array
    {
        $siteUrl = function_exists('home_url') ? (string) home_url('/') : '';
        if ($siteUrl === '' && function_exists('get_option')) {
            $siteUrl = (string) get_option('home', '');
        }

        return self::matchingZones($siteUrl, $zones);
    }

    /**
     * @param array<int,array<string,mixed>> $zones
     * @return array<int,array<string,mixed>>
     */
    public static function matchingZones(string $siteUrl, array $zones): array
    {
        $host = self::host($siteUrl);
        if ($host === '') {
            return [];
        }

        $matches = [];
        foreach ($zones as $zone) {
            if (!is_array($zone)) {
                continue;
            }
            $zoneName = self::zoneName((string) ($zone['name'] ?? ''));
            if ($zoneName !== '' && self::coversHost($zoneName, $host)) {
                $matches[] = $zone;
            }
        }
        usort($matches, static function (array $left, array $right): int {
            return strlen((string) ($right['name'] ?? '')) <=> strlen((string) ($left['name'] ?? ''));
        });

        return array_slice($matches, 0, 1);
    }

    private static function host(string $siteUrl): string
    {
        $parts = function_exists('wp_parse_url') ? wp_parse_url($siteUrl) : parse_url($siteUrl);
        $host = is_array($parts) && isset($parts['host']) ? strtolower(trim((string) $parts['host'])) : '';
        $host = rtrim($host, '.');

        return preg_match('/^[a-z0-9.-]+$/', $host) === 1 ? $host : '';
    }

    private static function zoneName(string $zoneName): string
    {
        $zoneName = rtrim(strtolower(trim($zoneName)), '.');

        return preg_match('/^[a-z0-9.-]+$/', $zoneName) === 1 ? $zoneName : '';
    }

    private static function coversHost(string $zoneName, string $host): bool
    {
        if ($zoneName === $host) {
            return true;
        }
        $suffix = '.' . $zoneName;

        return strlen($host) > strlen($suffix) && substr($host, -strlen($suffix)) === $suffix;
    }
}
