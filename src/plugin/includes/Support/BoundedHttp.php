<?php

declare(strict_types=1);

namespace ShieldX\Support;

defined('ABSPATH') || exit;

final class BoundedHttp
{
    public const LIMIT_ERROR = 'HTTP response exceeded its size limit or used an unsupported encoding.';

    /** Set the WordPress transport limit and reject encoded responses before Requests can decompress them. */
    public static function request(string $url, array $args, int $maximumBytes, callable $send)
    {
        $args['limit_response_size'] = $maximumBytes + 1;
        $args['decompress'] = false;
        $args['headers']['Accept-Encoding'] = 'identity';

        $normalizedUrl = class_exists('\WpOrg\Requests\Iri') ? (new \WpOrg\Requests\Iri($url))->uri : $url;
        $configure = static function ($requestUrl, $headers, $data, $type, $options) use ($url, $normalizedUrl, $maximumBytes): void {
            if (($requestUrl !== $url && $requestUrl !== $normalizedUrl) || !isset($options['hooks'])) {
                return;
            }
            $options['hooks']->register('request.progress', static function ($chunk, $received) use ($maximumBytes): void {
                if (strlen($chunk) > $maximumBytes - $received) {
                    throw self::limitExceeded();
                }
            });
            $options['hooks']->register('requests.before_parse', static function ($raw) use ($maximumBytes): void {
                $headers = explode("\r\n\r\n", (string) $raw, 2)[0];
                if (preg_match('/^Content-Encoding[ \t]*:/im', $headers)
                    || (preg_match('/^Content-Length:[ \t]*([0-9]+)[ \t]*\r?$/im', $headers, $length)
                        && (int) $length[1] > $maximumBytes)) {
                    throw self::limitExceeded();
                }
            });
        };
        $curl = static function ($handle, $requestArgs, $requestUrl) use ($url, $maximumBytes): void {
            if ($requestUrl === $url && function_exists('curl_setopt')) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt -- WordPress HTTP has no option for disabling cURL content decoding.
                if (!curl_setopt($handle, CURLOPT_HTTP_CONTENT_DECODING, false)) {
                    throw self::limitExceeded();
                }
                // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt -- Reject a declared oversized body before writing it.
                if (!curl_setopt($handle, CURLOPT_MAXFILESIZE_LARGE, $maximumBytes)) {
                    throw self::limitExceeded();
                }
            }
        };

        add_action('requests-requests.before_request', $configure, 10, 5);
        add_action('http_api_curl', $curl, 10, 3);
        try {
            $response = $send($url, $args);
            if (is_array($response)) {
                $headers = $response['headers'] ?? [];
                if (is_array($headers)) {
                    $headers = array_change_key_case($headers, CASE_LOWER);
                }
                $encoding = $headers['content-encoding'] ?? '';
                $length = $headers['content-length'] ?? '';
                if ($encoding !== '' || (is_numeric($length) && (float) $length > $maximumBytes)
                    || strlen((string) ($response['body'] ?? '')) > $maximumBytes
                    || stripos((string) ($response['error'] ?? ''), 'cURL error 63:') !== false) {
                    throw self::limitExceeded();
                }
            } elseif (function_exists('is_wp_error') && is_wp_error($response)
                && stripos($response->get_error_message(), 'cURL error 63:') !== false) {
                throw self::limitExceeded();
            }
            return $response;
        } finally {
            remove_action('requests-requests.before_request', $configure, 10);
            remove_action('http_api_curl', $curl, 10);
        }
    }

    private static function limitExceeded(): \LengthException
    {
        // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- This diagnostic is a constant and callers escape it at output.
        return new \LengthException(self::LIMIT_ERROR);
    }
}
