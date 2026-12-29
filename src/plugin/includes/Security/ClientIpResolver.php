<?php

declare(strict_types=1);

namespace ShieldX\Security;

defined('ABSPATH') || exit;

/**
 * Resolves the visitor IP without trusting spoofable proxy headers by default.
 */
final class ClientIpResolver
{
    private const HEADER_CF_CONNECTING_IP = 'cf_connecting_ip';
    private const HEADER_X_REAL_IP = 'x_real_ip';
    private const HEADER_X_FORWARDED_FOR = 'x_forwarded_for';

    /** @var array<string,string> */
    private const HEADER_SERVER_KEYS = [
        self::HEADER_CF_CONNECTING_IP => 'HTTP_CF_CONNECTING_IP',
        self::HEADER_X_REAL_IP => 'HTTP_X_REAL_IP',
        self::HEADER_X_FORWARDED_FOR => 'HTTP_X_FORWARDED_FOR',
    ];

    /** The addresses Cloudflare publishes at https://www.cloudflare.com/ips/. They are never trusted without the owner's choice. */
    public const CLOUDFLARE_RANGES = [
        '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18',
        '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
        '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
        '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
    ];

    /** @param array<int,string> $ranges */
    public static function ipInRanges(string $ip, array $ranges): bool
    {
        foreach ($ranges as $range) {
            if ($ip === $range || (strpos($range, '/') !== false && self::ipInCidr($ip, $range))) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string,mixed> $server
     */
    public static function fromServer(array $server, ?WafSettings $settings = null): string
    {
        $remote = self::remoteAddr($server);

        if (!$settings || $remote === '' || !self::isTrustedProxy($server, $settings)) {
            return $remote !== '' ? $remote : 'unknown';
        }

        $header = $settings->trustedProxyHeader();
        if ($header === '' || !isset(self::HEADER_SERVER_KEYS[$header])) {
            return $remote;
        }

        $headerValue = (string) ($server[self::HEADER_SERVER_KEYS[$header]] ?? '');
        $candidate = $header === self::HEADER_X_FORWARDED_FOR
            ? self::clientIpFromForwardedFor($headerValue, $settings)
            : self::normalizeIp(explode(',', $headerValue, 2)[0]);

        return $candidate !== '' ? $candidate : $remote;
    }

    /**
     * @param array<string,mixed> $server
     */
    public static function remoteAddr(array $server): string
    {
        return self::normalizeIp((string) ($server['REMOTE_ADDR'] ?? ''));
    }

    /**
     * Remove a valid port or IPv6 brackets and write IPv4-mapped IPv6 addresses
     * as IPv4, so one visitor has one address in every list. Returns an empty
     * string when the value is not an IP address.
     */
    public static function normalizeIp(string $value): string
    {
        $value = trim($value);
        if (preg_match('/^\[([^\[\]]+)\](?::(\d{1,5}))?$/', $value, $matches) === 1 && strpos($matches[1], ':') !== false) {
            $value = $matches[1];
        } elseif (preg_match('/^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/', $value, $matches) === 1) {
            $value = $matches[1];
        }

        if ((int) ($matches[2] ?? 0) > 65535 || !filter_var($value, FILTER_VALIDATE_IP)) {
            return '';
        }

        if (strpos($value, ':') !== false && function_exists('inet_pton')) {
            $packed = @inet_pton($value);
            if (is_string($packed) && strlen($packed) === 16 && strncmp($packed, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12) === 0) {
                return implode('.', array_map('ord', str_split(substr($packed, 12))));
            }
        }

        return $value;
    }

    /**
     * @param array<string,mixed> $server
     */
    public static function isTrustedProxy(array $server, ?WafSettings $settings = null): bool
    {
        if (!$settings) {
            return false;
        }

        $remote = self::remoteAddr($server);
        if ($remote === '') {
            return false;
        }

        foreach ($settings->trustedProxyCidrs() as $cidr) {
            if ($remote === $cidr || (strpos($cidr, '/') !== false && self::ipInCidr($remote, $cidr))) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string,mixed> $server
     */
    public static function trustedForwardedProto(array $server, ?WafSettings $settings = null): string
    {
        if (!self::isTrustedProxy($server, $settings)) {
            return '';
        }

        foreach (['HTTP_X_FORWARDED_PROTO', 'HTTP_X_FORWARDED_SCHEME'] as $key) {
            $value = strtolower(trim(explode(',', (string) ($server[$key] ?? ''))[0]));
            if (in_array($value, ['http', 'https'], true)) {
                return $value;
            }
        }

        if (in_array(strtolower((string) ($server['HTTP_X_FORWARDED_SSL'] ?? '')), ['on', '1'], true)) {
            return 'https';
        }

        if (in_array(strtolower((string) ($server['HTTP_FRONT_END_HTTPS'] ?? '')), ['on', '1'], true)) {
            return 'https';
        }

        return '';
    }

    public static function sanitizeProxyHeader(string $header): string
    {
        $header = strtolower(trim($header));

        return isset(self::HEADER_SERVER_KEYS[$header]) ? $header : '';
    }

    public static function sanitizeIpRange(string $value, bool $allowLoopback = false): string
    {
        $value = trim($value);

        if ($value === '') {
            return '';
        }

        $canonical = self::canonicalIp($value);
        if ($canonical !== '' && self::isAllowedTrustedProxyBase($canonical, $allowLoopback)) {
            return $canonical;
        }

        if (preg_match('~^([^/]+)/(\d{1,3})$~', $value, $matches) !== 1) {
            return '';
        }

        $ip = self::canonicalIp((string) $matches[1]);
        $prefix = (int) $matches[2];
        if ($ip === '' || !self::isAllowedTrustedProxyBase($ip, $allowLoopback)) {
            return '';
        }

        if (strpos($ip, ':') === false && strpos((string) $matches[1], ':') !== false) {
            // A range wider than the IPv4-mapped block cannot become an IPv4 range.
            $prefix -= 96;
        }

        $max = strpos($ip, ':') !== false ? 128 : 32;

        return ($prefix > 0 && $prefix <= $max) ? $ip . '/' . (string) $prefix : '';
    }

    public static function ipInCidr(string $ip, string $cidr): bool
    {
        [$range, $prefix] = array_pad(explode('/', $cidr, 2), 2, '');
        $prefix = (int) $prefix;
        if (!filter_var($ip, FILTER_VALIDATE_IP) || !filter_var($range, FILTER_VALIDATE_IP)) {
            return false;
        }

        $ipBin = inet_pton($ip);
        $rangeBin = inet_pton($range);

        if (!is_string($ipBin) || !is_string($rangeBin) || strlen($ipBin) !== strlen($rangeBin)) {
            return false;
        }

        $maxPrefix = strlen($ipBin) === 16 ? 128 : 32;
        if ($prefix < 0 || $prefix > $maxPrefix) {
            return false;
        }

        $bytes = intdiv($prefix, 8);
        $bits = $prefix % 8;

        if ($bytes > 0 && substr($ipBin, 0, $bytes) !== substr($rangeBin, 0, $bytes)) {
            return false;
        }

        if ($bits === 0) {
            return true;
        }

        $mask = (0xff << (8 - $bits)) & 0xff;

        return (ord($ipBin[$bytes]) & $mask) === (ord($rangeBin[$bytes]) & $mask);
    }

    private static function clientIpFromForwardedFor(string $headerValue, WafSettings $settings): string
    {
        foreach (array_reverse(explode(',', $headerValue)) as $part) {
            $ip = self::normalizeIp($part);
            if ($ip === '') {
                // Values left of an unreadable hop can come from the visitor.
                return '';
            }
            if (!self::isTrustedProxyIp($ip, $settings)) {
                return $ip;
            }
        }

        // An all-trusted chain has no verifiable client hop. Falling back to
        // the direct peer is safer than accepting a spoofable leftmost value.
        return '';
    }

    private static function isTrustedProxyIp(string $ip, WafSettings $settings): bool
    {
        foreach ($settings->trustedProxyCidrs() as $cidr) {
            if ($ip === $cidr || (strpos($cidr, '/') !== false && self::ipInCidr($ip, $cidr))) {
                return true;
            }
        }

        return false;
    }

    private static function canonicalIp(string $ip): string
    {
        $ip = filter_var($ip, FILTER_VALIDATE_IP) ? self::normalizeIp($ip) : '';
        if (!filter_var($ip, FILTER_VALIDATE_IP) || !function_exists('inet_pton') || !function_exists('inet_ntop')) {
            return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '';
        }

        $packed = @inet_pton($ip);
        if (!is_string($packed)) {
            return '';
        }

        $canonical = @inet_ntop($packed);

        return is_string($canonical) ? $canonical : '';
    }

    private static function isAllowedTrustedProxyBase(string $ip, bool $allowLoopback = false): bool
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return false;
        }

        if ($allowLoopback && self::isLoopbackIp($ip)) {
            return true;
        }

        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_RES_RANGE) !== false;
    }

    private static function isLoopbackIp(string $ip): bool
    {
        return $ip === '::1' || strpos($ip, '127.') === 0;
    }
}
