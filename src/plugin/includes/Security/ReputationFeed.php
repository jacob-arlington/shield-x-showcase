<?php

declare(strict_types=1);

namespace ShieldX\Security;

defined('ABSPATH') || exit;

use ShieldX\Core\SchedulerBridge;

final class ReputationFeed
{
    public const HOOK = 'shieldx_reputation_feed_refresh';

    private const MAX_RESPONSE_BYTES = 524288;
    private const REFRESH_DELAY_SECONDS = 60;
    /** WordPress loads these lists on every request. This limits only the lists of the feed, never those of the owner. */
    private const MAX_LIST_ENTRIES = 10000;

    /** @var array<int,string> */
    private static $feedListKeys = [
        'ips',
        'ip_blocklist',
        'ip_blocklist_cidrs',
        'hostnames',
        'hosts',
        'hostname_blocklist',
        'user_agents',
        'user_agent_blocklist',
        'allowlist',
        'allowed',
    ];

    /** @var array<int,string> */
    private static $feedMetadataKeys = [
        'version',
        'updated_at',
        'generated_at',
        'source',
        'description',
    ];

    public static function scheduleRefresh(): bool
    {
        if (!SchedulerBridge::active()) {
            self::clearScheduled();
            return false;
        }

        if (!function_exists('wp_schedule_single_event')) {
            return false;
        }

        if (function_exists('wp_next_scheduled') && (int) wp_next_scheduled(self::HOOK) > 0) {
            return true;
        }

        return (bool) wp_schedule_single_event(time() + self::REFRESH_DELAY_SECONDS, self::HOOK);
    }

    public static function clearScheduled(): void
    {
        if (function_exists('wp_clear_scheduled_hook')) {
            wp_clear_scheduled_hook(self::HOOK);
        }
    }

    public static function runScheduled(): void
    {
        self::runNow();
    }

    /** @return array{ok:bool,message:string} */
    public static function runNow(): array
    {
        try {
            $before = RateLimitOptionStore::read(WafSettings::OPTION_NAME);
            $settings = (new WafSettings($before['value'] ?? []))->all();
            $url = (string) $settings['reputation_feed_url'];
            $refresh = $url === ''
                ? self::result(false, [], __('Refresh skipped. Configure a reputation feed URL first.', 'xerotact-shield-x-security'))
                : self::refresh($url);
            $next = [
                'reputation_last_attempt' => time(),
                'reputation_last_status' => $url === '' ? 'skipped' : 'failed',
                'reputation_last_error' => $url !== '' && !$refresh['ok'] ? $refresh['message'] : '',
            ];
            if ($refresh['ok']) {
                $next['reputation_last_status'] = 'completed';
                foreach (['reputation_ip_blocklist', 'reputation_hostname_blocklist', 'reputation_user_agent_blocklist'] as $key) {
                    $next[$key] = (array) ($refresh['settings'][$key] ?? []);
                }
                $next['reputation_last_refresh'] = (int) ($refresh['settings']['reputation_last_refresh'] ?? time());
                $next['reputation_last_error'] = (string) ($refresh['settings']['reputation_last_error'] ?? '');
            }

            // A request can outlive a settings edit. Merge only our fields into the current row.
            $current = RateLimitOptionStore::read(WafSettings::OPTION_NAME);
            $fields = ['reputation_feed_url' => true] + array_fill_keys(array_keys($next), true);
            $latest = $current['value'] ?? [];
            if ($before['exists'] !== $current['exists']
                || array_intersect_key($before['value'] ?? [], $fields) !== array_intersect_key($latest, $fields)) {
                return self::supersededRefresh();
            }
            $normalized = (new WafSettings(array_replace($latest, $next)))->all();
            $desired = array_replace($latest, array_intersect_key($normalized, $next));
            if (!RateLimitOptionStore::compareAndSwap($current, ['exists' => true, 'value' => $desired], WafSettings::OPTION_NAME)) {
                return self::supersededRefresh();
            }
            return ['ok' => $refresh['ok'], 'message' => $refresh['message']];
        } catch (\Throwable $error) {
            \ShieldX\Support\ErrorLog::write('SHIELD-X reputation refresh failed: ' . $error->getMessage());
            return ['ok' => false, 'message' => __('Could not read or save the reputation feed settings. Please retry.', 'xerotact-shield-x-security')];
        }
    }

    private static function supersededRefresh(): array
    {
        return ['ok' => false, 'message' => __('Refresh skipped because the settings changed. Review the current feed and retry.', 'xerotact-shield-x-security')];
    }

    /**
     * @return array{ok:bool,settings:array<string,mixed>,message:string}
     */
    public static function refresh(string $url): array
    {
        $url = self::sanitizeUrl($url);
        if ($url === '') {
            return self::result(false, [], __('Enter a valid public HTTPS JSON feed URL.', 'xerotact-shield-x-security'));
        }

        if (!function_exists('wp_remote_get') || !function_exists('wp_remote_retrieve_response_code') || !function_exists('wp_remote_retrieve_body')) {
            return self::result(false, [], __('WordPress HTTP API is unavailable on this host.', 'xerotact-shield-x-security'));
        }

        try {
            $response = \ShieldX\Support\PublicFeedHttp::get($url, [
                'timeout' => 8,
                'headers' => [
                    'Accept' => 'application/json',
                    'User-Agent' => 'SHIELD-X/' . (defined('SHIELDX_VERSION') ? SHIELDX_VERSION : 'dev'),
                ],
            ], self::MAX_RESPONSE_BYTES);
        } catch (\Throwable $error) {
            return self::result(false, [], sprintf(
                /* translators: %s is an HTTP transport error message. */
                __('Feed request failed: %s', 'xerotact-shield-x-security'),
                $error->getMessage()
            ));
        }

        if (function_exists('is_wp_error') && is_wp_error($response)) {
            return self::result(false, [], $response->get_error_message());
        }

        $code = (int) wp_remote_retrieve_response_code($response);
        if ($code < 200 || $code >= 300) {
            return self::result(false, [], sprintf(
                /* translators: %d is an HTTP response code. */
                __('Feed returned HTTP %d.', 'xerotact-shield-x-security'),
                $code
            ));
        }

        $body = (string) wp_remote_retrieve_body($response);
        if (strlen($body) > self::MAX_RESPONSE_BYTES) {
            return self::result(false, [], __('Feed response exceeded the size limit.', 'xerotact-shield-x-security'));
        }

        $decoded = \ShieldX\Support\Json::decodeArray($body, self::MAX_RESPONSE_BYTES);
        if (!is_array($decoded)) {
            return self::result(false, [], __('Feed response was not valid JSON.', 'xerotact-shield-x-security'));
        }

        $schemaError = self::schemaError($decoded);
        if ($schemaError !== '') {
            return self::result(false, [], $schemaError);
        }

        $settings = self::limitLists(self::settingsFromPayload($decoded));
        $settings['reputation_last_refresh'] = time();

        return self::result(true, $settings, trim(__('Reputation feed refreshed.', 'xerotact-shield-x-security') . ' ' . $settings['reputation_last_error']));
    }

    /**
     * @param array<string,mixed> $settings
     * @return array<string,mixed>
     */
    private static function limitLists(array $settings): array
    {
        $settings['reputation_last_error'] = '';
        foreach (['reputation_ip_blocklist', 'reputation_hostname_blocklist', 'reputation_user_agent_blocklist'] as $key) {
            if (count($settings[$key]) > self::MAX_LIST_ENTRIES) {
                $settings[$key] = array_slice($settings[$key], 0, self::MAX_LIST_ENTRIES);
                $settings['reputation_last_error'] = sprintf(
                    /* translators: %s is the largest number of entries used from one list of the feed. */
                    __('The feed is too long. Only the first %s entries of each list are used.', 'xerotact-shield-x-security'),
                    number_format(self::MAX_LIST_ENTRIES)
                );
            }
        }

        return $settings;
    }

    /**
     * @param array<string,mixed> $payload
     * @return array<string,mixed>
     */
    public static function settingsFromPayload(array $payload): array
    {
        return [
            'reputation_ip_blocklist' => self::listFromPayload($payload, ['ips', 'ip_blocklist', 'ip_blocklist_cidrs'], 'ip'),
            'reputation_hostname_blocklist' => self::listFromPayload($payload, ['hostnames', 'hosts', 'hostname_blocklist'], 'hostname'),
            'reputation_user_agent_blocklist' => self::listFromPayload($payload, ['user_agents', 'user_agent_blocklist'], 'user_agent'),
            'reputation_allowlist' => self::listFromPayload($payload, ['allowlist', 'allowed']),
        ];
    }

    /**
     * @param array<string,mixed> $payload
     * @param array<int,string>   $keys
     * @return array<int,string>
     */
    private static function listFromPayload(array $payload, array $keys, string $type = 'text'): array
    {
        $items = [];
        foreach ($keys as $key) {
            if (!isset($payload[$key])) {
                continue;
            }

            $value = $payload[$key];
            if (is_string($value)) {
                // Keep the comma inside a browser name such as "(KHTML, like Gecko)".
                $value = preg_split($type === 'user_agent' ? '~[\r\n]+|\([^()\r\n]*+\)(*SKIP)(*FAIL)|,~' : '~[\r\n,]+~', $value) ?: [];
            }

            if (!is_array($value)) {
                continue;
            }

            foreach ($value as $entry) {
                if (is_scalar($entry)) {
                    $entry = trim((string) $entry);
                    if ($entry !== '' && self::isSafeFeedListValue($entry, $type)) {
                        $items[$entry] = $entry;
                    }
                }
            }
        }

        return array_values($items);
    }

    private static function isSafeFeedListValue(string $value, string $type): bool
    {
        if ($type === 'ip') {
            return self::isPublicIpOrNarrowCidr($value);
        }

        if ($type === 'hostname') {
            return self::isSafeFeedHostname($value);
        }

        return true;
    }

    private static function isPublicIpOrNarrowCidr(string $value): bool
    {
        if (strpos($value, '/') === false) {
            return self::isPublicIp($value);
        }

        [$ip, $prefix] = array_pad(explode('/', $value, 2), 2, '');
        if (!ctype_digit($prefix) || !filter_var($ip, FILTER_VALIDATE_IP) || !self::isPublicIp($ip)) {
            return false;
        }

        $isIpv6 = strpos($ip, ':') !== false;
        $prefixLength = (int) $prefix;
        // Feed CIDRs are deliberately conservative: broad ranges can include
        // private or reserved addresses even when their base address is public.
        return $isIpv6
            ? $prefixLength >= 64 && $prefixLength <= 128
            : $prefixLength >= 24 && $prefixLength <= 32;
    }

    private static function isSafeFeedHostname(string $hostname): bool
    {
        $hostname = strtolower(trim($hostname, '.'));
        if ($hostname === '' || !filter_var($hostname, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)) {
            return false;
        }

        if (in_array($hostname, ['localhost', 'localhost.localdomain'], true)) {
            return false;
        }

        foreach (['.local', '.localhost', '.internal', '.home.arpa'] as $suffix) {
            if (substr($hostname, -strlen($suffix)) === $suffix) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param array<string,mixed> $payload
     */
    private static function schemaError(array $payload): string
    {
        $hasSupportedList = false;

        foreach ($payload as $key => $value) {
            $key = (string) $key;
            if (!in_array($key, self::$feedListKeys, true)) {
                if (!in_array($key, self::$feedMetadataKeys, true)) {
                    return __('Feed JSON contains an unsupported top-level key.', 'xerotact-shield-x-security');
                }

                continue;
            }

            $hasSupportedList = true;
            if (!is_string($value) && !is_array($value)) {
                return __('Feed list values must be strings or arrays.', 'xerotact-shield-x-security');
            }

            if (is_array($value)) {
                foreach ($value as $entry) {
                    if (!is_scalar($entry)) {
                        return __('Feed list entries must be scalar values.', 'xerotact-shield-x-security');
                    }
                }
            }
        }

        return $hasSupportedList ? '' : __('Feed JSON did not contain any supported reputation lists.', 'xerotact-shield-x-security');
    }

    public static function sanitizeUrl(string $url): string
    {
        $url = trim($url);
        if (!self::isSafeFeedUrl($url)) {
            return '';
        }

        return function_exists('esc_url_raw') ? esc_url_raw($url) : $url;
    }

    public static function isSafeFeedUrl(string $url): bool
    {
        $url = trim($url);
        return strlen($url) <= WafSettings::MAX_REPUTATION_FEED_URL_LENGTH && \ShieldX\Support\PublicFeedHttp::isSafeUrl($url);
    }

    private static function isPublicIp(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
    }

    /**
     * @param array<string,mixed> $settings
     * @return array{ok:bool,settings:array<string,mixed>,message:string}
     */
    private static function result(bool $ok, array $settings, string $message): array
    {
        return [
            'ok' => $ok,
            'settings' => $settings,
            'message' => $message,
        ];
    }
}
