<?php

declare(strict_types=1);

namespace ShieldX\Support;

defined('ABSPATH') || exit;

final class PublicFeedHttp
{
    private const DNS_CACHE_SECONDS = 60;

    public static function isSafeUrl(string $url): bool
    {
        $host = self::host($url);
        return $host !== '' && self::publicAddresses($host) !== null;
    }

    /** @return array|\WP_Error */
    public static function get(string $url, array $args, int $maximumBytes)
    {
        $host = self::host($url);
        $addresses = $host !== '' ? self::publicAddresses($host) : null;
        if (empty($addresses)) {
            throw new \RuntimeException('Feed host could not be resolved to a public IP address.');
        }

        $transport = \WpOrg\Requests\Transport\Curl::class;
        if (!class_exists($transport) || !$transport::test(['ssl' => true]) || !function_exists('curl_setopt_array') || !defined('CURLOPT_RESOLVE')) {
            throw new \RuntimeException('Feed fetch requires a cURL transport that supports pinning.');
        }

        $ip = reset($addresses);
        $port = (int) (wp_parse_url($url, PHP_URL_PORT) ?? 443);
        $address = strpos($ip, ':') !== false ? '[' . $ip . ']' : $ip;
        $literalHost = filter_var($host, FILTER_VALIDATE_IP) !== false;
        $pinned = false;
        $configure = static function ($requestUrl, $headers, $data, $type, &$options) use ($transport, $host, $port, $address, $literalHost, &$pinned): void {
            if (self::host($requestUrl) !== $host || (int) (wp_parse_url($requestUrl, PHP_URL_PORT) ?? 443) !== $port) {
                return;
            }
            if (!empty($options['proxy'])) {
                throw new \RuntimeException('Feed fetch requires a direct connection to the validated public IP address.');
            }
            $options['transport'] = $transport;
            $options['hooks']->register('curl.before_send', static function ($handle) use ($host, $port, $address, $literalHost, &$pinned): void {
                $curlOptions = [CURLOPT_PROXY => '', CURLOPT_FOLLOWLOCATION => false];
                if (!$literalHost) {
                    $curlOptions[CURLOPT_RESOLVE] = [$host . ':' . $port . ':' . $address];
                }
                // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt_array -- WordPress has no request option for DNS pinning.
                if (!curl_setopt_array($handle, $curlOptions)) {
                    throw new \RuntimeException('Feed fetch could not pin the validated public IP address.');
                }
                $pinned = true;
            });
        };

        $args['redirection'] = 0;
        $args['sslverify'] = true;
        // This helper validates all addresses and pins the connection, including for IPv6-only hosts.
        $args['reject_unsafe_urls'] = false;
        add_action('requests-requests.before_request', $configure, PHP_INT_MAX, 5);
        try {
            $response = BoundedHttp::request($url, $args, $maximumBytes, 'wp_remote_get');
            if (!$pinned && !(function_exists('is_wp_error') && is_wp_error($response))) {
                throw new \RuntimeException('Feed fetch did not use the pinned cURL transport.');
            }
            return $response;
        } finally {
            remove_action('requests-requests.before_request', $configure, PHP_INT_MAX);
        }
    }

    private static function host(string $url): string
    {
        if (!filter_var($url, FILTER_VALIDATE_URL)) {
            return '';
        }
        $parts = wp_parse_url($url);
        if (strtolower((string) ($parts['scheme'] ?? '')) !== 'https' || isset($parts['user']) || isset($parts['pass'])
            || !in_array((int) ($parts['port'] ?? 443), [80, 443, 8080], true)) {
            return '';
        }
        $host = strtolower(trim((string) ($parts['host'] ?? ''), '[]'));
        if (filter_var($host, FILTER_VALIDATE_IP)) {
            return $host;
        }
        if (!preg_match('/^(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]*$/D', $host)
            || preg_match('/(?:^|\.)(?:localhost|local|internal|home\.arpa)$/D', $host)) {
            return '';
        }
        return $host;
    }

    /** @return list<string>|null Null means at least one address was disallowed. */
    private static function publicAddresses(string $host): ?array
    {
        if (filter_var($host, FILTER_VALIDATE_IP)) {
            return self::publicIp($host) ? [$host] : null;
        }
        if (!function_exists('dns_get_record')) {
            return [];
        }

        $key = 'shieldx_public_feed_dns_' . hash('sha256', $host);
        $addresses = get_transient($key);
        if (!is_array($addresses)) {
            // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- DNS lookup failure is handled as an unavailable feed.
            $records = @dns_get_record($host, DNS_A | DNS_AAAA);
            $addresses = array_merge(array_column($records ?: [], 'ip'), array_column($records ?: [], 'ipv6'));
            set_transient($key, $addresses, self::DNS_CACHE_SECONDS);
        }
        foreach ($addresses as $address) {
            if (!is_string($address) || !self::publicIp($address)) {
                return null;
            }
        }

        // Prefer IPv4 on dual-stack hosts that lack IPv6 egress.
        usort($addresses, static function (string $left, string $right): int {
            return (strpos($left, ':') !== false) <=> (strpos($right, ':') !== false);
        });
        return array_values($addresses);
    }

    private static function publicIp(string $address): bool
    {
        if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return false;
        }
        $bytes = inet_pton($address);
        if ($bytes === false) {
            return false;
        }
        if (strlen($bytes) === 16) {
            return (ord($bytes[0]) & 0xe0) === 0x20
                && !(substr($bytes, 0, 2) === "\x20\x01" && ord($bytes[2]) < 2)
                && !in_array(substr($bytes, 0, 2), ["\x20\x02", "\x3f\xff"], true)
                && substr($bytes, 0, 4) !== "\x20\x01\x0d\xb8";
        }
        return !preg_match('/^(?:0|192\.0\.(?:0|2)|192\.88\.99|198\.(?:18|19|51\.100)|203\.0\.113)\./', $address)
            && (ord($bytes[0]) < 224)
            && !(ord($bytes[0]) === 100 && (ord($bytes[1]) & 0xc0) === 64);
    }
}
