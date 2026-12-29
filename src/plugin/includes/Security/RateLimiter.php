<?php

declare(strict_types=1);

namespace ShieldX\Security;

defined('ABSPATH') || exit;

use ShieldX\Storage\FileStorage;
use ShieldX\Support\Json;
use ShieldX\Support\RequestPath;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Request-time rate limiter uses APCu when available and locked local state files as a shared-hosting fallback.

/**
 * @phpstan-type RateLimitState array{
 *     version:int, last_pruned_at:int,
 *     requests:array<string,array<string,mixed>>, logins:array<string,array<string,mixed>>
 * }
 */
final class RateLimiter
{
    private const STATE_DIRECTORY = 'cache/rate-limit-state';
    private const MAX_STATE_BYTES = 1048576;
    private const MAX_TRACKED_REQUEST_CLIENTS_PER_SHARD = 256;
    private const MAX_TRACKED_LOGIN_IDENTITIES_PER_SHARD = 256;
    private const MAX_REQUEST_EVENTS_PER_CLIENT = 64;
    // Keep a full shard of overflowing clients below MAX_STATE_BYTES.
    private const MAX_REQUEST_OVERFLOW_BUCKETS = 40;
    private const MAX_BURST_OVERFLOW_BUCKETS = 20;
    private const PRUNE_INTERVAL_SECONDS = 300;
    private const APCU_TTL_SECONDS = 3600;
    private const APCU_MUTEX_TTL_SECONDS = 2;
    private const APCU_MUTEX_RETRIES = 5;
    private const APCU_MUTEX_WAIT_MICROSECONDS = 2000;
    private const FALLBACK_STATE_TTL_SECONDS = 90000;
    private const FALLBACK_LOCK_TTL_SECONDS = 5;
    private const FALLBACK_LOCK_RETRIES = 5;
    private const FALLBACK_LOCK_WAIT_MICROSECONDS = 10000;
    // Buckets that use the limits of the search profile or the general limits.
    private const DERIVED_BUCKETS = ['rest_search', 'options'];
    private const SHOP_ORDER_ROUTE = '~^/wc/store(?:/v1)?/(?:checkout(?:/\d+)?|cart/(?:apply-coupon|coupons))/?$~';
    /** WooCommerce and WordPress refuse a batch with more entries as a whole. */
    private const MAX_BATCH_ENTRIES = 25;
    private const SENSITIVE_PROFILES = ['login_post', 'xmlrpc_post', 'rest_user_enumeration', 'password_reset', 'comment_submission'];

    /** @var FileStorage */
    private $storage;

    /** @var RateLimitSettings */
    private $settings;

    /** @var AuditLogger|null */
    private $logger;

    public function __construct(FileStorage $storage, RateLimitSettings $settings, ?AuditLogger $logger = null)
    {
        $this->storage = $storage;
        $this->settings = $settings;
        $this->logger = $logger;
    }

    /**
     * @param array<string,mixed> $request
     * @return array<string,mixed>
     */
    public function assessRequest(array $request): array
    {
        $options = self::isOptionsRequest($request);
        $profile = '';
        $profileSettings = [];
        // The first enabled profile counts. A password reset without its own profile counts as a login.
        $profiles = $options ? [] : self::endpointProfilesForRequest($request);
        foreach ($profiles as $profile) {
            $profileSettings = $this->settings->endpointProfile($profile);
            if ($profileSettings['enabled']) {
                break;
            }
        }
        $endpointEnabled = !empty($profileSettings['enabled']);
        $bucket = $endpointEnabled ? $profile : 'global';
        $configuration = $endpointEnabled ? $profileSettings : [
            'enabled' => $this->settings->requestRateEnabled(),
            'mode' => $this->settings->requestRateMode(),
            'limit' => $this->settings->requestLimit(),
            'window_seconds' => $this->settings->requestWindowSeconds(),
            'burst_limit' => $this->settings->burstLimit(),
            'burst_window_seconds' => $this->settings->burstWindowSeconds(),
        ];

        if ($options) {
            // A browser asks before each request to another site. These questions must not use up the limit of the requests.
            $bucket = 'options';
            $configuration['limit'] *= 2;
            $configuration['burst_limit'] *= 2;
        } elseif ($endpointEnabled && $profile === 'search' && self::isRestSearch($request)) {
            // A search box can ask once per typed letter.
            $bucket = 'rest_search';
            $configuration['limit'] *= 3;
            $configuration['burst_limit'] *= 3;
        }

        $ip = self::normalizeIp((string) ($request['ip'] ?? 'unknown'));
        // Without a client address, never pool unrelated page views. Keep a separate
        // counter per sensitive endpoint, using its configured or inherited limits.
        $sensitive = array_values(array_intersect($endpointEnabled ? [$profile] : $profiles, self::SENSITIVE_PROFILES));
        if ($ip === 'unknown' && $sensitive !== []) {
            $bucket = in_array('login_post', $sensitive, true) ? 'login_post' : $sensitive[0];
        }
        // One batch can hold many orders and coupons. Each of them counts.
        $weight = $bucket === 'shop_checkout' ? max(1, self::batchedShopOrders($request)) : 1;
        $result = $this->assessBucket($request, $bucket, $configuration, $ip, $weight);

        return $this->applyStorageFailurePolicy($result, $profile, $endpointEnabled);
    }

    /**
     * Fail closed only for enabled, high-confidence authentication and
     * enumeration profiles. All other traffic retains the existing
     * availability-safe degraded-storage behavior.
     *
     * @param array<string,mixed> $result
     * @return array<string,mixed>
     */
    private function applyStorageFailurePolicy(array $result, string $profile, bool $endpointEnabled): array
    {
        if (
            !$endpointEnabled
            || !in_array($profile, self::SENSITIVE_PROFILES, true)
            || !array_key_exists('storage_ready', $result)
            || $result['storage_ready'] !== false
        ) {
            return $result;
        }

        $result['limited'] = true;
        $result['action'] = 'block';
        $result['reason'] = 'storage_unavailable';
        $result['retry_after'] = 0;
        $result['log_event'] = true;

        return $result;
    }

    /**
     * @param array<string,mixed> $request
     * @param array<string,mixed> $configuration
     * @return array<string,mixed>
     */
    private function assessBucket(array $request, string $profile, array $configuration, string $ip, int $weight = 1): array
    {
        $enabled = !empty($configuration['enabled']);
        $mode = (string) ($configuration['mode'] ?? 'log_only');
        $limit = max(2, (int) ($configuration['limit'] ?? 120));
        $windowSeconds = max(10, (int) ($configuration['window_seconds'] ?? 60));
        $burstLimit = max(2, (int) ($configuration['burst_limit'] ?? 40));
        $burstWindowSeconds = max(5, (int) ($configuration['burst_window_seconds'] ?? 10));
        $base = [
            'enabled' => $enabled,
            'mode' => $mode,
            'profile' => $profile,
            'limited' => false,
            'action' => 'allow',
            'reason' => '',
            'retry_after' => 0,
            'count' => 0,
            'limit' => $limit,
            'window_seconds' => $windowSeconds,
            'burst_count' => 0,
            'burst_limit' => $burstLimit,
            'burst_window_seconds' => $burstWindowSeconds,
            'skipped' => false,
        ];

        if (!$enabled) {
            return $base;
        }

        if (($ip === 'unknown' && !in_array($profile, self::SENSITIVE_PROFILES, true)) || self::isSkippedRequest($request)) {
            $base['skipped'] = true;

            return $base;
        }

        $refresh = $profile === 'global' && self::isWooCommerceRefresh($request);
        if ($refresh) {
            $base['profile'] = 'woocommerce_refresh';
        }
        // Only the background cart refresh stops early. The order review belongs to the checkout and keeps the full limit.
        $cartLimit = $refresh && $request['query_string'] === 'wc-ajax=get_refreshed_fragments' && $this->settings->limitsCartRefreshesEarly()
            ? intdiv($limit * 2, 3)
            : 0;

        $now = time();
        $key = $profile === 'global'
            ? hash('sha256', $ip)
            : hash('sha256', $ip . '|' . $profile);

        return $this->withState(function (array &$state, bool $writable) use ($base, $ip, $key, $now, $mode, $limit, $windowSeconds, $burstLimit, $burstWindowSeconds, $profile, $refresh, $cartLimit, $weight): array {
            $this->maybePruneState($state, $now);
            $this->pruneRequestClient($state, $key, $now);

            $client = isset($state['requests'][$key]) && is_array($state['requests'][$key])
                ? $state['requests'][$key]
                : [];

            // Keep both histories under one IP lock. Only the short burst is separate.
            // No session identifiers or user-supplied keys are used for accounting.
            $refreshState = is_array($client['wc_refresh'] ?? null) ? $client['wc_refresh'] : [];
            $active = $refresh ? $refreshState : $client;
            $other = $refresh ? $client : $refreshState;
            $otherEvents = empty($other['events']) ? [] : self::pruneTimestamps(self::timestampsFrom($other['events']), $now - $windowSeconds);
            $otherOverflow = self::requestOverflowState($other, 'request', $windowSeconds, $now);
            $otherCount = count($otherEvents) + $otherOverflow['count'];

            $currentEventState = $this->requestEventState($active, $now, false);
            $currentEvents = $currentEventState['events'];
            $currentWindowEvents = self::pruneTimestamps($currentEvents, $now - $windowSeconds);
            $currentBurstEvents = self::pruneTimestamps($currentEvents, $now - $burstWindowSeconds);
            $alreadyWindowLimited = $otherCount + count($currentWindowEvents) + (int) $currentEventState['request_overflow_count'] + $weight > $limit;
            $alreadyBurstLimited = count($currentBurstEvents) + (int) $currentEventState['burst_overflow_count'] + $weight > $burstLimit;
            $refreshCount = count($currentWindowEvents) + (int) $currentEventState['request_overflow_count'];
            $alreadyCartLimited = $cartLimit > 0 && $refreshCount >= $cartLimit;
            $eventState = ($alreadyWindowLimited || $alreadyBurstLimited || $alreadyCartLimited)
                ? $currentEventState
                : $this->requestEventState($active, $now, true, $weight);
            $events = $eventState['events'];

            $windowEvents = self::pruneTimestamps($events, $now - $windowSeconds);
            $burstEvents = self::pruneTimestamps($events, $now - $burstWindowSeconds);
            $count = $otherCount + count($windowEvents) + (int) $eventState['request_overflow_count'] + ($alreadyWindowLimited ? $weight : 0);
            $burstCount = count($burstEvents) + (int) $eventState['burst_overflow_count'] + ($alreadyBurstLimited ? $weight : 0);
            $limited = $alreadyWindowLimited || $alreadyBurstLimited || $alreadyCartLimited || $count > $limit || $burstCount > $burstLimit;
            $reason = '';
            $retryAfter = 0;

            if ($burstCount > $burstLimit) {
                $reason = 'burst';
                $retryAfter = self::retryAfterWithOverflow(
                    $burstEvents,
                    (int) $eventState['burst_overflow_count'],
                    (int) $eventState['burst_overflow_until'],
                    $burstWindowSeconds,
                    $now
                );
            }
            if ($count > $limit) {
                $reason = $reason ?: 'sustained';
                $retryAfter = max($retryAfter, self::retryAfterWithOverflow(
                    array_merge($windowEvents, $otherEvents),
                    (int) $eventState['request_overflow_count'] + $otherOverflow['count'],
                    max((int) $eventState['request_overflow_until'], $otherOverflow['until']),
                    $windowSeconds,
                    $now
                ));
            }

            if ($limited && $weight > 1) {
                // A batch needs room for all its entries, not only for one.
                $retryAfter = max(
                    $retryAfter,
                    $burstCount > $burstLimit ? self::secondsUntilExpired($eventState['burst_overflow_buckets'], $burstEvents, $burstCount - $burstLimit, $burstWindowSeconds, $now) : 0,
                    $count > $limit ? self::secondsUntilExpired($eventState['request_overflow_buckets'], $windowEvents, $count - $limit, $windowSeconds, $now) : 0
                );
            }

            if ($alreadyCartLimited) {
                if ($reason === '') {
                    $reason = 'cart_refresh';
                    $count = $refreshCount + 1;
                    $base['limit'] = $cartLimit;
                }
                $retryAfter = max($retryAfter, self::secondsUntilExpired(
                    $currentEventState['request_overflow_buckets'],
                    $currentWindowEvents,
                    $refreshCount - $cartLimit + 1,
                    $windowSeconds,
                    $now
                ));
            }

            $lastLimitedAt = (int) ($client['last_limited_at'] ?? 0);
            $lastReason = (string) ($client['last_reason'] ?? '');
            $logEvent = $limited && ($lastLimitedAt <= $now - 60 || $lastReason !== $reason);

            $updatedClient = array_merge($client, $refresh ? ['wc_refresh' => $eventState] : $eventState, [
                'ip' => $ip,
                'profile' => $profile,
                'last_seen' => $now,
                'last_limited_at' => $limited ? $now : (int) ($client['last_limited_at'] ?? 0),
                'last_reason' => $limited ? $reason : (string) ($client['last_reason'] ?? ''),
            ]);

            if (($alreadyWindowLimited || $alreadyBurstLimited || $alreadyCartLimited) && !$logEvent) {
                $updatedClient['last_seen'] = (int) ($client['last_seen'] ?? $now);
                $updatedClient['last_limited_at'] = (int) ($client['last_limited_at'] ?? 0);
                $updatedClient['last_reason'] = (string) ($client['last_reason'] ?? '');
            }

            if ($updatedClient !== $client) {
                $state['requests'][$key] = $updatedClient;
            }

            return array_merge($base, [
                'storage_ready' => $writable,
                'limited' => $limited,
                'action' => $limited && $mode === 'enforce' ? 'block' : ($limited ? 'log' : 'allow'),
                'reason' => $reason,
                'retry_after' => $retryAfter,
                'count' => $count,
                'burst_count' => $burstCount,
                'log_event' => $logEvent,
            ]);
        }, 'requests', $key);
    }

    /**
     * @return array<string,mixed>
     */
    public function loginLockoutStatus(string $ip, string $username): array
    {
        $base = [
            'enabled' => $this->settings->loginProtectionEnabled(),
            'locked' => false,
            'retry_after' => 0,
            'failures' => 0,
            'limit' => $this->settings->loginFailureLimit(),
            'window_seconds' => $this->settings->loginWindowSeconds(),
            'lockout_seconds' => $this->settings->loginLockoutSeconds(),
        ];

        if (!$this->settings->loginProtectionEnabled()) {
            return $base;
        }

        $now = time();
        $status = $this->loginStatusForIdentities($this->loginIdentities($ip, $username), $now);

        if (!empty($status['pressure_delay']) && get_transient(self::successfulPeerKey($ip, $username))) {
            $status['pressure_delay'] = 0;
        }
        return array_merge($base, $status);
    }

    /**
     * @return array<string,mixed>
     */
    public function recordLoginFailure(string $ip, string $username): array
    {
        $base = [
            'enabled' => $this->settings->loginProtectionEnabled(),
            'locked' => false,
            'new_lockout' => false,
            'retry_after' => 0,
            'failures' => 0,
            'limit' => $this->settings->loginFailureLimit(),
            'window_seconds' => $this->settings->loginWindowSeconds(),
            'lockout_seconds' => $this->settings->loginLockoutSeconds(),
        ];

        if (!$this->settings->loginProtectionEnabled()) {
            return $base;
        }

        $now = time();
        $result = $this->recordLoginFailureForIdentities($this->loginIdentities($ip, $username), $now);

        return array_merge($base, $result);
    }

    private static function successfulPeerKey(string $ip, string $username): string
    {
        return 'shieldx_login_peer_' . hash('sha256', self::normalizeIp($ip) . '|' . self::normalizeUsername($username));
    }

    public function pressureRetryAfter(string $ip, string $username, int $delay): int
    {
        $key = hash('sha256', 'pressure|' . self::successfulPeerKey($ip, $username));
        $result = $this->withState(static function (array &$state) use ($key, $delay): array {
            $now = time();
            $entry = $state['requests'][$key] ?? [];
            $ready = (int) ($entry['ready'] ?? 0);
            if (!$ready) {
                $ready = $now + $delay;
            }
            if ($ready <= $now) {
                unset($state['requests'][$key]);
                return ['seconds' => 0];
            }
            $state['requests'][$key] = ['ready' => $ready, 'last_seen' => $now];
            return ['seconds' => $ready - $now];
        }, 'requests', $key);
        return (int) ($result['seconds'] ?? 0);
    }

    public function clearLoginFailures(string $ip, string $username): void
    {
        if (!$this->settings->loginProtectionEnabled()) {
            return;
        }

        if (self::normalizeIp($ip) !== 'unknown') {
            set_transient(self::successfulPeerKey($ip, $username), 1, 30 * 86400);
        }
        foreach ($this->loginIdentities($ip, $username) as $identity) {
            if ($identity['bucket'] === 'ip') {
                continue;
            }
            $this->withState(function (array &$state) use ($identity): array {
                unset($state['logins'][$identity['key']]);

                return [];
            }, 'logins', $this->loginShardKey($identity));
        }
    }

    /**
     * @return array{ip:string,request_state_removed:int,login_lockouts_removed:int}
     */
    public function clearIp(string $ip): array
    {
        $ip = self::normalizeIp($ip);

        if ($ip === 'unknown') {
            return [
                'ip' => '',
                'request_state_removed' => 0,
                'login_lockouts_removed' => 0,
            ];
        }

        $requestStateRemoved = 0;
        $requestKeys = [hash('sha256', $ip)];
        foreach (array_merge(RateLimitSettings::ENDPOINT_PROFILES, self::DERIVED_BUCKETS) as $profile) {
            $requestKeys[] = hash('sha256', $ip . '|' . $profile);
        }

        foreach ($requestKeys as $key) {
            $requestStateRemoved += (int) $this->withState(function (array &$state) use ($key): int {
                $removed = isset($state['requests'][$key]) ? 1 : 0;
                unset($state['requests'][$key]);

                return $removed;
            }, 'requests', $key);
        }

        $clearLogins = static function (array &$state) use ($ip): int {
            $removed = 0;
            foreach ($state['logins'] as $identityKey => $identity) {
                if (is_array($identity) && ($identity['ip'] ?? '') === $ip) {
                    unset($state['logins'][$identityKey]);
                    $removed++;
                }
            }

            return $removed;
        };
        $loginLockoutsRemoved = (int) $this->withState($clearLogins, 'logins', hash('sha256', 'ip|' . $ip));
        foreach ($this->stateFiles('logins') as $file) {
            $loginLockoutsRemoved += (int) $this->withStateFile($file, $clearLogins);
        }

        return [
            'ip' => $ip,
            'request_state_removed' => (int) $requestStateRemoved,
            'login_lockouts_removed' => $loginLockoutsRemoved,
        ];
    }

    public function storageDriver(): string
    {
        if ($this->apcuAvailable()) {
            return 'apcu';
        }

        return $this->directoryWritable($this->stateDirectory()) ? 'file' : 'wordpress_options_fallback';
    }

    /**
     * @return array<string,mixed>
     */
    public function summary(): array
    {
        $now = time();
        $storageDriver = $this->storageDriver();
        $apcuReady = $storageDriver === 'apcu';
        $fileReady = $storageDriver === 'file';
        $fallbackReady = function_exists('get_option') && function_exists('update_option') && function_exists('add_option') && function_exists('delete_option');
        $countersPrecise = $fileReady;
        $requestTrackedClients = 0;
        $recentLimitedClients = 0;
        $loginTrackedIdentities = 0;
        $lockedIdentities = 0;

        if ($countersPrecise) {
            foreach ($this->stateFiles('requests') as $file) {
                $state = $this->readStateFile($file);
                $requestTrackedClients += count($state['requests']);
                foreach ($state['requests'] as $client) {
                    if (is_array($client) && (int) ($client['last_limited_at'] ?? 0) >= $now - $this->requestWindows($client)[0]) {
                        $recentLimitedClients++;
                    }
                }
            }

            foreach ($this->stateFiles('logins') as $file) {
                $state = $this->readStateFile($file);
                foreach ($state['logins'] as $identity) {
                    if (!is_array($identity)) {
                        continue;
                    }
                    if ((int) ($identity['lockout_until'] ?? 0) > $now) {
                        $lockedIdentities++;
                    }
                    $loginTrackedIdentities++;
                }
            }
        }

        return [
            'state_directory' => $this->stateDirectory(),
            'storage_ready' => $apcuReady || $fileReady || $fallbackReady,
            'storage_driver' => $storageDriver,
            'counters_precise' => $countersPrecise,
            'settings' => $this->settings->all(),
            'request' => [
                'enabled' => $this->settings->requestRateEnabled(),
                'mode' => $this->settings->requestRateMode(),
                'limit' => $this->settings->requestLimit(),
                'window_seconds' => $this->settings->requestWindowSeconds(),
                'burst_limit' => $this->settings->burstLimit(),
                'burst_window_seconds' => $this->settings->burstWindowSeconds(),
                'tracked_clients' => $requestTrackedClients,
                'recent_limited_clients' => $recentLimitedClients,
            ],
            'login' => [
                'enabled' => $this->settings->loginProtectionEnabled(),
                'failure_limit' => $this->settings->loginFailureLimit(),
                'window_seconds' => $this->settings->loginWindowSeconds(),
                'lockout_seconds' => $this->settings->loginLockoutSeconds(),
                'tracked_identities' => $loginTrackedIdentities,
                'locked_identities' => $lockedIdentities,
            ],
        ];
    }

    /**
     * @param array<string,mixed> $request
     */
    private static function isWooCommerceRefresh(array $request): bool
    {
        if (($request['method'] ?? '') !== 'POST') {
            return false;
        }

        $query = $request['query_string'] ?? '';
        if (!in_array($query, ['wc-ajax=get_refreshed_fragments', 'wc-ajax=update_order_review'], true)) {
            return false;
        }

        // WooCommerce registers these handlers before init. Require its exact
        // home endpoint and a single action, never an arbitrary URL with a marker.
        $action = substr($query, strlen('wc-ajax='));
        if (!function_exists('has_action') || !has_action('wc_ajax_' . $action)) {
            return false;
        }
        $path = wp_parse_url(home_url('/'), PHP_URL_PATH);

        return is_string($path) && ($request['uri'] ?? '') === $path . '?' . $query;
    }

    /**
     * @param array<string,mixed> $request
     */
    public static function endpointProfileForRequest(array $request): string
    {
        return self::endpointProfilesForRequest($request)[0] ?? '';
    }

    /**
     * @param array<string,mixed> $request
     * @return array<int,string>
     */
    private static function endpointProfilesForRequest(array $request): array
    {
        $method = strtoupper((string) ($request['method'] ?? 'GET'));
        $uri = (string) ($request['uri'] ?? '');
        $paths = RequestPath::scriptPaths($uri !== '' ? $uri : self::requestPath($request, $uri), (string) ($request['script'] ?? ''));
        $query = isset($request['query_string']) && is_scalar($request['query_string'])
            ? (string) $request['query_string']
            : '';
        if ($query === '') {
            $query = self::queryString($uri);
        }
        $queryValues = [];
        parse_str($query, $queryValues);

        if ($method === 'POST' && preg_grep('~/wp-login\.php$~', $paths) !== []) {
            if (in_array(self::requestActionName($request, $query), ['lostpassword', 'retrievepassword', 'resetpass', 'rp'], true)) {
                return ['password_reset', 'login_post'];
            }
            return ['login_post'];
        }
        if ($method === 'POST' && preg_grep('~/wp-signup\.php$~', $paths) !== []) {
            return ['login_post'];
        }

        $routes = self::restRoutes($request, $paths, $queryValues);
        $profiles = [];
        if ($method === 'POST' && preg_grep('~/xmlrpc\.php$~', $paths) !== []) {
            $profiles = ['xmlrpc_post'];
        } elseif (preg_grep('~/wp-json/wp/v2/users(?:/|$)~', $paths) !== [] || preg_grep('~^/wp/v2/users(?:/|$)~', $routes) !== []) {
            $profiles = ['rest_user_enumeration'];
        } elseif ($method === 'POST' && preg_grep('~/wp-comments-post\.php$~', $paths) !== []) {
            $profiles = ['comment_submission'];
        } elseif ($routes !== []) {
            $profiles = self::restProfiles($request, $routes, $queryValues, $method);
        }

        // Plugins read their forms before WordPress looks at the route, so a route in a field or in the query does not stop a
        // login. Only the plain REST address does, and apps create users there with the same field names.
        $prefix = function_exists('rest_get_url_prefix') ? trim((string) rest_get_url_prefix(), '/') : 'wp-json';
        $rest = preg_grep('~^/wp-json/~', $paths) !== [] && strpos(explode('?', $uri, 2)[0], '/' . $prefix . '/') !== false;
        $fields = $method === 'POST' && !$rest ? self::formFields($request) : [];
        if ($fields !== []) {
            // Logins count first and orders last, so that added order fields do not give a login or comment the higher limit.
            $profiles = array_merge(
                self::loginFormProfiles($request, $fields, $paths, $query),
                $profiles,
                self::isShopForm($request, $fields, $paths, $query, $queryValues) ? ['shop_checkout'] : []
            );
        }
        if ($profiles !== [] || $routes !== []) {
            return $profiles;
        }

        $term = self::textValue($queryValues, 's');
        if ($term === '' && preg_grep('~^/wp-admin/|\.php$~', array_diff($paths, ['/index.php'])) === []) {
            $term = self::textValue($fields, 's');
        }
        $base = isset($GLOBALS['wp_rewrite']->search_base) && is_string($GLOBALS['wp_rewrite']->search_base) ? strtolower(trim($GLOBALS['wp_rewrite']->search_base, '/')) : 'search';
        if (in_array($method, ['GET', 'HEAD', 'POST'], true)
            && ($term !== '' || ($base !== '' && preg_grep('~^/' . preg_quote($base, '~') . '/[^/]~', $paths) !== []))) {
            return ['search'];
        }

        return [];
    }

    /**
     * The REST routes this address can name. WordPress reads a route from the address, the query or a posted field.
     *
     * @param array<string,mixed> $request
     * @param array<int,string> $paths
     * @param array<int|string,mixed> $query
     * @return array<int,string>
     */
    private static function restRoutes(array $request, array $paths, array $query): array
    {
        $routes = [];
        foreach ($paths as $path) {
            if (strpos($path, '/wp-json/') === 0) {
                $routes[] = substr($path, strlen('/wp-json'));
            }
        }
        foreach ([self::textValue($query, 'rest_route'), self::textValue($request, 'posted_rest_route')] as $route) {
            if ($route !== '') {
                $routes[] = '/' . ltrim(strtolower($route), '/');
            }
        }

        return $routes;
    }

    /**
     * @param array<string,mixed> $request
     * @param array<int,string> $routes
     * @param array<int|string,mixed> $query
     * @return array<int,string>
     */
    private static function restProfiles(array $request, array $routes, array $query, string $method): array
    {
        $method = self::methodOverride($request, $query) ?: $method;
        if ($method === 'POST') {
            if (preg_grep('~^/(?:jwt-auth/v1/token|simple-jwt-login/v1/auth|aam/v[12]/authenticate|api-bearer-auth/v1/login)/?$~', $routes) !== []) {
                return ['login_post'];
            }
            if (preg_grep('~^/wp/v2/comments/?$~', $routes) !== []) {
                return ['comment_submission'];
            }
            // Before version 11.3.1 WooCommerce also accepted its routes in the batch of WordPress.
            if (preg_grep(self::SHOP_ORDER_ROUTE, $routes) !== []
                || (preg_grep('~^/(?:wc/store(?:/v1)?/batch|batch/v1)/?$~', $routes) !== [] && self::batchedShopOrders($request) > 0)) {
                return ['shop_checkout'];
            }
        }
        // Editors look up links, pictures and categories while they type.
        if (in_array($method, ['GET', 'HEAD'], true) && self::textValue($query, 'search') !== '' && empty($request['signed_in_editor'])) {
            return ['search'];
        }

        return [];
    }

    /**
     * How many orders and coupons a REST batch holds. WordPress takes the list from the JSON body, the form fields or the
     * address, and reads each path like a web address, so a host or a query can stand around the route.
     *
     * @param array<string,mixed> $request
     */
    private static function batchedShopOrders(array $request): int
    {
        $body = self::textValue($request, 'body');
        $json = Json::decodeArrayRaw($body);
        $orders = 0;
        foreach ([$json ?? [], self::formFields($request), self::requestQueryValues($request)] as $source) {
            $found = 0;
            foreach (is_array($source['requests'] ?? null) ? array_slice($source['requests'], 0, self::MAX_BATCH_ENTRIES) : [] as $entry) {
                if (!is_array($entry) || !is_string($entry['path'] ?? null) || !is_string($entry['method'] ?? 'POST') || strtoupper($entry['method'] ?? 'POST') !== 'POST') {
                    continue;
                }
                $path = wp_parse_url($entry['path'], PHP_URL_PATH);
                $found += is_string($path) && preg_match(self::SHOP_ORDER_ROUTE, RequestPath::clean($path)) === 1 ? 1 : 0;
            }
            $orders = max($orders, $found);
        }

        if ($json === null && !empty($request['body_truncated']) && !isset($request['posted_fields'])) {
            // Only the start of a very long body is read. The rest can hold a full list of orders.
            return self::MAX_BATCH_ENTRIES;
        }

        // A cut or broken JSON text has no list to count.
        return $orders === 0 && $json === null && preg_match('~apply-coupon|cart\\\\?/coupons~i', $body) === 1 ? 1 : $orders;
    }

    /**
     * Logins and password resets that a plugin or theme accepts on its own pages. The form fields show them, because the owner
     * chooses the addresses.
     *
     * @param array<string,mixed> $request
     * @param array<int|string,mixed> $fields
     * @param array<int,string> $paths
     * @return array<int,string>
     */
    private static function loginFormProfiles(array $request, array $fields, array $paths, string $query): array
    {
        $action = self::formAction($request, $fields, $paths, $query);
        if ($action === null) {
            return [];
        }
        if (self::textValue($fields, 'wc_reset_password') !== '' || preg_match('~(?:lost|forgot|reset|retrieve)[_-]?pass~', $action) === 1) {
            return ['password_reset', 'login_post'];
        }

        $user = $password = false;
        foreach ($fields as $name => $value) {
            // Ultimate Member adds the number of the form to the field names.
            $name = (string) preg_replace('~-\d+$~', '', strtolower((string) $name));
            $user = $user || in_array($name, ['username', 'user', 'log', 'user_login', 'email', 'user_email'], true);
            $password = $password || in_array($name, ['password', 'pwd', 'pass', 'user_pass', 'user_password'], true);
        }

        return ($user && $password) || isset($fields['woocommerce-register-nonce']) ? ['login_post'] : [];
    }

    /**
     * An order or a coupon that WooCommerce accepts outside its REST addresses.
     *
     * @param array<string,mixed> $request
     * @param array<int|string,mixed> $fields
     * @param array<int,string> $paths
     * @param array<int|string,mixed> $queryValues
     */
    private static function isShopForm(array $request, array $fields, array $paths, string $query, array $queryValues): bool
    {
        $action = self::formAction($request, $fields, $paths, $query);
        if ($action === null) {
            return false;
        }

        // WooCommerce cleans the name of the action in the same way before it runs it.
        return in_array(sanitize_text_field(self::textValue($queryValues, 'wc-ajax')), ['checkout', 'apply_coupon'], true)
            || in_array($action, ['woocommerce_checkout', 'woocommerce_apply_coupon'], true)
            || array_intersect_key($fields, ['woocommerce-process-checkout-nonce' => 1, 'woocommerce_checkout_place_order' => 1, 'woocommerce_pay' => 1]) !== []
            || (self::textValue($fields, 'apply_coupon') !== '' && self::textValue($fields, 'coupon_code') !== '');
    }

    /**
     * The AJAX action of a form, an empty text for a form on a page, and null for a form in the dashboard.
     *
     * @param array<string,mixed> $request
     * @param array<int|string,mixed> $fields
     * @param array<int,string> $paths
     */
    private static function formAction(array $request, array $fields, array $paths, string $query): ?string
    {
        // The dashboard is a file that runs. An address that only contains the folder name is an ordinary page.
        $script = strtolower(self::textValue($request, 'script'));
        $files = $script !== '' ? [$script] : $paths;
        if (preg_grep('~/wp-admin/admin-ajax\.php$~', $files) !== []) {
            return strtolower(self::textValue($fields, 'action')) ?: self::requestActionName($request, $query);
        }

        return preg_grep('~/wp-admin/~', $files) !== [] ? null : '';
    }

    /**
     * @param array<string,mixed> $request
     * @return array<int|string,mixed>
     */
    private static function formFields(array $request): array
    {
        if (isset($request['posted_fields']) && is_array($request['posted_fields'])) {
            return $request['posted_fields'];
        }
        $fields = [];
        if (stripos(self::textValue($request, 'content_type'), 'application/x-www-form-urlencoded') !== false) {
            parse_str(self::textValue($request, 'body'), $fields);
        }

        return $fields;
    }

    /** @param array<int|string,mixed> $values */
    private static function textValue(array $values, string $name): string
    {
        return isset($values[$name]) && is_scalar($values[$name]) ? trim((string) $values[$name]) : '';
    }

    /**
     * WordPress lets a REST request name another method than the one it was sent with.
     *
     * @param array<string,mixed> $request
     * @param array<int|string,mixed> $query
     */
    private static function methodOverride(array $request, array $query): string
    {
        $headers = isset($request['headers']) && is_array($request['headers']) ? $request['headers'] : [];

        return strtoupper(self::textValue($query, '_method') ?: self::textValue($headers, 'x-http-method-override'));
    }

    /** @param array<string,mixed> $request */
    private static function isRestSearch(array $request): bool
    {
        $query = self::requestQueryValues($request);

        return self::restRoutes($request, RequestPath::cleanPaths((string) ($request['uri'] ?? '')), $query) !== [];
    }

    /** @param array<string,mixed> $request */
    private static function isOptionsRequest(array $request): bool
    {
        return strtoupper((string) ($request['method'] ?? '')) === 'OPTIONS'
            && self::methodOverride($request, self::requestQueryValues($request)) === '';
    }

    /**
     * @param array<string,mixed> $request
     * @return array<int|string,mixed>
     */
    private static function requestQueryValues(array $request): array
    {
        $values = [];
        parse_str(self::textValue($request, 'query_string') ?: self::queryString((string) ($request['uri'] ?? '')), $values);

        return $values;
    }

    /**
     * @param array<string,mixed> $request
     */
    public static function isSkippedRequest(array $request): bool
    {
        $method = strtoupper((string) ($request['method'] ?? ''));
        $uri = (string) ($request['uri'] ?? '');
        $query = isset($request['query_string']) && is_scalar($request['query_string'])
            ? (string) $request['query_string']
            : '';
        if ($query === '') {
            $query = self::queryString($uri);
        }

        $path = self::requestPath($request, $uri);
        // The server decodes an address only once. Decoding it twice here would skip the limit for another page.
        $decoded = rawurldecode($path !== '' ? $path : $uri);
        $path = str_replace('\\', '/', strtolower($decoded));
        $script = (string) ($request['script'] ?? '');

        if (in_array($path, [RequestPath::adminEndpointPath('admin-ajax.php'), RequestPath::adminEndpointPath('admin-post.php')], true)) {
            $action = self::requestActionName($request, $query);
            if ($action !== '' && strpos($action, 'shieldx_') === 0 && self::currentRequestCanManageShieldX()) {
                return true;
            }
        }

        // With a query, another method or another spelling WordPress builds a full page for this address.
        if ($decoded === '/robots.txt' && $query === '' && in_array($method, ['', 'GET', 'HEAD'], true)
            && ($script === '' || $script === $path || basename($script) === 'index.php')) {
            return true;
        }

        $skipExact = [
            '/wp-admin/load-styles.php',
            '/wp-admin/load-scripts.php',
        ];

        if ((in_array($path, $skipExact, true) && ($script === '' || $script === $path)) || \ShieldX\Core\Plugin::isVerifiedCronSpawn($request)) {
            return true;
        }

        return \ShieldX\Core\Plugin::isStaticAssetInspectionBypassUri($uri, $method);
    }

    private static function queryString(string $uri): string
    {
        $withoutFragment = explode('#', $uri, 2)[0];

        return explode('?', $withoutFragment, 2)[1] ?? '';
    }

    /**
     * @param array<string,mixed> $request
     */
    private static function requestPath(array $request, string $uri): string
    {
        if (isset($request['path']) && is_scalar($request['path'])) {
            $provided = (string) $request['path'];
            if ($provided !== '' && strpos($provided, '?') === false && strpos($provided, '#') === false) {
                return $provided;
            }
        }

        $path = explode('?', explode('#', $uri, 2)[0], 2)[0];
        if (preg_match('~^https?://[^/]+(?P<path>/.*)?$~i', $path, $matches)) {
            $path = isset($matches['path']) && $matches['path'] !== '' ? $matches['path'] : '/';
        }

        return $path;
    }

    /**
     * @param array<string,mixed> $request
     */
    private static function requestActionName(array $request, string $query): string
    {
        $parsed = [];
        parse_str($query, $parsed);
        $action = isset($parsed['action']) && is_scalar($parsed['action']) ? (string) $parsed['action'] : '';

        if ($action === '' && isset($request['body']) && is_scalar($request['body'])) {
            $body = (string) $request['body'];
            $posted = [];
            parse_str($body, $posted);
            $action = isset($posted['action']) && is_scalar($posted['action']) ? (string) $posted['action'] : '';
            if ($action === '') {
                $action = self::actionFromInspectionBody($body);
            }
        }

        return strtolower((string) preg_replace('/[^a-z0-9_:-]+/i', '', trim($action)));
    }

    private static function actionFromInspectionBody(string $body): string
    {
        foreach (preg_split('/\r\n|\n|\r|&/', $body) ?: [] as $line) {
            $line = trim((string) $line);
            if (stripos($line, 'action=') !== 0) {
                continue;
            }

            return substr($line, 7);
        }

        return '';
    }

    private static function currentRequestCanManageShieldX(): bool
    {
        $capability = defined('SHIELDX_MANAGE_CAPABILITY') ? (string) SHIELDX_MANAGE_CAPABILITY : 'manage_options';

        return function_exists('current_user_can') && current_user_can($capability);
    }

    public static function normalizeIp(string $ip): string
    {
        $ip = trim($ip);
        $packed = @inet_pton($ip);
        if ($packed === false || trim($packed, "\0") === '') {
            return 'unknown';
        }

        if (strlen($packed) === 16 && substr($packed, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
            return self::normalizeIp((string) inet_ntop(substr($packed, 12)));
        }
        if (strlen($packed) === 16) {
            $packed = self::bucketIpv6Address($packed, self::ipv6PrefixBits());
        }

        $normalized = @inet_ntop($packed);

        return is_string($normalized) && filter_var($normalized, FILTER_VALIDATE_IP) ? strtolower($normalized) : 'unknown';
    }

    private static function ipv6PrefixBits(): int
    {
        $bits = 64;
        if (function_exists('apply_filters')) {
            try {
                $filtered = apply_filters('shieldx_rate_limiter_ipv6_prefix_bits', $bits);
                $bits = is_numeric($filtered) ? (int) $filtered : $bits;
            } catch (\Throwable $error) {
                \ShieldX\Support\ErrorLog::write('SHIELD-X rate limiter IPv6 prefix filter failed: ' . $error->getMessage());
            }
        }

        return max(32, min(128, $bits));
    }

    private static function bucketIpv6Address(string $packed, int $prefixBits): string
    {
        $bytes = array_values(unpack('C*', $packed) ?: []);
        if (count($bytes) !== 16) {
            return $packed;
        }

        for ($index = 0; $index < 16; $index++) {
            $remaining = $prefixBits - ($index * 8);
            if ($remaining >= 8) {
                continue;
            }

            if ($remaining <= 0) {
                $bytes[$index] = 0;
                continue;
            }

            $mask = (0xFF << (8 - $remaining)) & 0xFF;
            $bytes[$index] = $bytes[$index] & $mask;
        }

        return pack('C*', ...$bytes);
    }

    /**
     * @param callable $callback
     * @return mixed
     */
    private function withState(callable $callback, string $scope = 'global', string $shardKey = 'global')
    {
        if ($this->apcuAvailable()) {
            return $this->withApcuState($scope, $shardKey, $callback);
        }

        if (!$this->ensureStateDirectory()) {
            return $this->withFallbackState($scope, $shardKey, $callback, 'private_storage_unavailable');
        }

        $file = $this->stateFileFor($scope, $shardKey);
        return $file !== '' ? $this->withStateFile($file, $callback, $scope, $shardKey) : $this->withFallbackState($scope, $shardKey, $callback, 'private_storage_unavailable');
    }

    /**
     * @param callable $callback
     * @return mixed
     */
    private function withApcuState(string $scope, string $shardKey, callable $callback)
    {
        $key = $this->apcuStateKey($scope, $shardKey);
        $lockKey = $key . '_lock';
        $locked = false;

        for ($attempt = 0; $attempt < self::APCU_MUTEX_RETRIES; $attempt++) {
            if (apcu_add($lockKey, 1, self::APCU_MUTEX_TTL_SECONDS)) {
                $locked = true;
                break;
            }

            usleep(self::APCU_MUTEX_WAIT_MICROSECONDS);
        }

        if (!$locked) {
            $this->logDegradedState($scope, 'apcu_mutex_unavailable');
            $state = self::emptyState();

            return $callback($state, false);
        }

        $success = false;
        try {
            $state = apcu_fetch($key, $success);
            $state = $success && is_array($state) ? $state : self::emptyState();
            $before = self::stateFingerprint($state);

            $result = $callback($state, true);
            $this->capState($state, $scope, $shardKey);
            if (self::stateFingerprint($state) !== $before && !apcu_store($key, $state, $this->apcuTtlSeconds()) && is_array($result)) {
                $result['storage_ready'] = false;
            }

            return $result;
        } finally {
            apcu_delete($lockKey);
        }
    }

    private function apcuAvailable(): bool
    {
        if (defined('PHP_SAPI') && PHP_SAPI === 'cli') {
            return false;
        }

        if (!function_exists('apcu_add') || !function_exists('apcu_delete') || !function_exists('apcu_fetch') || !function_exists('apcu_store')) {
            return false;
        }

        if (function_exists('apcu_enabled')) {
            return (bool) apcu_enabled();
        }

        $enabled = strtolower((string) ini_get('apc.enabled'));

        return !in_array($enabled, ['', '0', 'off', 'false', 'no'], true);
    }

    private function apcuTtlSeconds(): int
    {
        return max(
            self::APCU_TTL_SECONDS,
            $this->settings->requestWindowSeconds(),
            $this->settings->burstWindowSeconds(),
            $this->settings->loginWindowSeconds(),
            $this->settings->loginLockoutSeconds()
        ) + 60;
    }

    private function apcuStateKey(string $scope, string $shardKey): string
    {
        $scope = in_array($scope, ['requests', 'logins'], true) ? $scope : 'global';
        $hash = preg_match('/^[a-f0-9]{64}$/', $shardKey) === 1 ? $shardKey : hash('sha256', $shardKey);

        $site = function_exists('get_current_blog_id') ? get_current_blog_id() : 0;
        $namespace = hash('sha256', ABSPATH . '|' . $this->storage->baseDir() . '|' . $site);

        return 'shieldx_rate_limit_' . $namespace . '_' . $scope . '_' . $hash;
    }

    /**
     * @param callable $callback
     * @return mixed
     */
    private function withStateFile(string $file, callable $callback, string $protectedScope = '', string $protectedKey = '')
    {
        $directory = dirname($file);
        $handle = $this->directoryWritable($directory) ? fopen($file, 'c+') : false;

        if (!$handle) {
            return $this->withFallbackState($protectedScope, $protectedKey, $callback, 'state_file_unavailable');
        }

        try {
            $locked = flock($handle, LOCK_EX);
            if (!$locked) {
                return $this->withFallbackState($protectedScope, $protectedKey, $callback, 'state_file_lock_unavailable');
            }

            rewind($handle);
            $contents = stream_get_contents($handle);
            $contents = is_string($contents) ? $contents : '';
            $state = strlen($contents) > self::MAX_STATE_BYTES ? self::emptyState() : self::stateFromJson($contents);
            $before = self::stateFingerprint($state);

            $result = $callback($state, $locked);
            $this->capState($state, $protectedScope, $protectedKey);
            if (self::stateFingerprint($state) === $before) {
                flock($handle, LOCK_UN);

                return $result;
            }

            rewind($handle);
            $truncated = ftruncate($handle, 0);
            $json = wp_json_encode($state);
            $payload = is_string($json) ? $json : '{}';
            $bytes = $truncated ? fwrite($handle, $payload) : false;
            if ($truncated && $bytes !== strlen($payload)) {
                rewind($handle);
                ftruncate($handle, 0);
                $bytes = fwrite($handle, $payload);
            }
            $written = $truncated && $bytes === strlen($payload);
            if ($written) {
                fflush($handle);
            } elseif (is_array($result)) {
                $result['storage_ready'] = false;
            }

            flock($handle, LOCK_UN);

            return $result;
        } finally {
            fclose($handle);
        }
    }

    /**
     * Preserve login and request state when the private filesystem is unavailable.
     * The option-backed lock avoids a transient read/write race across PHP workers.
     *
     * @param callable $callback
     * @return mixed
     */
    private function withFallbackState(string $scope, string $shardKey, callable $callback, string $reason)
    {
        $scope = in_array($scope, ['requests', 'logins'], true) ? $scope : 'global';
        $this->logDegradedState($scope, $reason);
        $shieldxStateKey = $this->fallbackStateKey($scope, $shardKey);

        // One stored row is always complete. A visitor who is already over the limit or locked out usually changes nothing,
        // so the refusal needs no lock and no write. A login that is still allowed needs the lock: it shows that the next
        // failure can be stored.
        $seen = $this->fallbackState($shieldxStateKey);
        if ($scope === 'logins' ? $seen['logins'] !== [] : !empty($seen['requests'][$shardKey]['last_limited_at'])) {
            $state = $seen;
            $result = $callback($state, true);
            if (($scope !== 'logins' || (is_array($result) && !empty($result['locked']))) && self::compactState($state) === $seen) {
                return $result;
            }
        }

        $lockKey = $this->fallbackLockKey($scope, $shardKey);
        $lockToken = $this->acquireFallbackLock($lockKey);

        if ($lockToken === '') {
            $this->logDegradedState($scope, 'fallback_lock_unavailable');
            $state = $this->fallbackState($shieldxStateKey);

            return $callback($state, false);
        }

        try {
            $this->forgetFallbackCopy($shieldxStateKey);
            $state = $this->fallbackState($shieldxStateKey);
            $before = self::stateFingerprint($state);
            $result = $callback($state, true);
            $this->capState($state, $scope, $shardKey);
            $state = self::compactState($state);

            if (self::stateFingerprint($state) !== $before && (!function_exists('set_transient') || !set_transient($shieldxStateKey, $state, self::FALLBACK_STATE_TTL_SECONDS))) {
                if (is_array($result)) {
                    $result['storage_ready'] = false;
                }
            }

            return $result;
        } finally {
            $this->releaseFallbackLock($lockKey, $lockToken);
        }
    }

    private function logDegradedState(string $scope, string $reason): void
    {
        if ($this->logger instanceof AuditLogger) {
            $this->logger->warning('rate_limiter.storage_degraded', [
                'scope' => $scope,
                'reason' => $reason,
            ]);
        }
    }

    /**
     * @param array<string,mixed> $state
     */
    private static function stateFingerprint(array $state): string
    {
        return hash('sha256', serialize($state));
    }

    /**
     * @return RateLimitState
     */
    private function fallbackState(string $key): array
    {
        if (!function_exists('get_transient')) {
            return self::emptyState();
        }

        return self::compactState(self::stateFromValue(get_transient($key)));
    }

    /**
     * Leave out the empty values of each visitor. Every reader uses the same defaults, and the row is less than half as large.
     *
     * @param RateLimitState $state
     * @return RateLimitState
     */
    private static function compactState(array $state): array
    {
        foreach ($state['requests'] as $key => $client) {
            if (is_array($client)) {
                $state['requests'][$key] = array_filter($client, static function ($value): bool {
                    return !in_array($value, [0, '', [], 'global'], true);
                });
            }
        }

        return $state;
    }

    /** WordPress keeps what this request read earlier. Under the lock only the stored row counts. */
    private function forgetFallbackCopy(string $key): void
    {
        if (function_exists('wp_using_ext_object_cache') && wp_using_ext_object_cache()) {
            wp_cache_get($key, 'transient', true);
        } else {
            self::forgetOptionCopy('_transient_' . $key);
            self::forgetOptionCopy('_transient_timeout_' . $key);
        }
    }

    /** WordPress also remembers which options do not exist. Another worker can have added this one since then. */
    private static function forgetOptionCopy(string $name): void
    {
        if (!function_exists('wp_cache_delete')) {
            return;
        }
        wp_cache_delete($name, 'options');
        $missing = wp_cache_get('notoptions', 'options', true);
        if (is_array($missing) && isset($missing[$name])) {
            unset($missing[$name]);
            wp_cache_set('notoptions', $missing, 'options');
        }
    }

    private function fallbackStateKey(string $scope, string $shardKey): string
    {
        unset($shardKey);

        return 'shieldx_rl_state_' . $scope;
    }

    private function fallbackLockKey(string $scope, string $shardKey): string
    {
        unset($shardKey);

        return 'shieldx_rl_lock_' . $scope;
    }

    private function acquireFallbackLock(string $key): string
    {
        if (!function_exists('add_option') || !function_exists('get_option') || !function_exists('delete_option')) {
            return '';
        }

        $token = hash('sha256', $key . '|' . microtime(true) . '|' . (string) wp_rand());

        for ($attempt = 0; $attempt < self::FALLBACK_LOCK_RETRIES; $attempt++) {
            // Without this, add_option() trusts an old copy and can replace the lock of another worker.
            self::forgetOptionCopy($key);
            $lock = [
                'token' => $token,
                'until' => time() + self::FALLBACK_LOCK_TTL_SECONDS,
            ];

            if (add_option($key, $lock, '', false)) {
                return $token;
            }

            $existing = get_option($key, []);
            $until = is_array($existing) && isset($existing['until']) && is_numeric($existing['until'])
                ? (int) $existing['until']
                : 0;
            if ($until > 0 && $until <= time()) {
                delete_option($key);
                continue;
            }

            usleep(self::FALLBACK_LOCK_WAIT_MICROSECONDS);
        }

        return '';
    }

    private function releaseFallbackLock(string $key, string $token): void
    {
        if ($token === '' || !function_exists('get_option') || !function_exists('delete_option')) {
            return;
        }

        $existing = get_option($key, []);
        if (is_array($existing) && isset($existing['token']) && is_string($existing['token']) && hash_equals($token, $existing['token'])) {
            delete_option($key);
        }
    }

    private function stateDirectory(): string
    {
        return $this->storage->baseDir() . '/' . self::STATE_DIRECTORY;
    }

    private function stateFileFor(string $scope, string $shardKey): string
    {
        $scope = in_array($scope, ['requests', 'logins'], true) ? $scope : 'global';
        $hash = preg_match('/^[a-f0-9]{64}$/', $shardKey) === 1 ? $shardKey : hash('sha256', $shardKey);

        return $this->storage->sensitiveFile($this->stateDirectory() . '/' . $scope . '-' . substr($hash, 0, 2) . '.json', true);
    }

    private function ensureStateDirectory(): bool
    {
        $this->storage->ensure();
        $directory = $this->stateDirectory();
        if (!is_dir($directory) && !is_file($directory)) {
            if (function_exists('wp_mkdir_p')) {
                wp_mkdir_p($directory);
            }
        }

        return is_dir($directory) && $this->directoryWritable($directory);
    }

    /**
     * @return array<int,string>
     */
    private function stateFiles(?string $scope = null): array
    {
        $directory = $this->stateDirectory();
        if (!is_dir($directory)) {
            return [];
        }

        $scope = in_array($scope, ['requests', 'logins'], true) ? $scope : null;
        $files = glob($directory . '/*.json') ?: [];
        return array_values(array_filter($files, static function (string $file) use ($scope): bool {
            return is_file($file) && ($scope === null || strpos(FileStorage::logicalFilename($file), $scope . '-') === 0);
        }));
    }

    /**
     * @return RateLimitState
     */
    private function readStateFile(string $file): array
    {
        if (!is_file($file) || filesize($file) > self::MAX_STATE_BYTES) {
            return self::emptyState();
        }

        $contents = file_get_contents($file);

        return is_string($contents) ? self::stateFromJson($contents) : self::emptyState();
    }

    private function directoryWritable(string $directory): bool
    {
        if (!is_dir($directory)) {
            return false;
        }

        if (function_exists('wp_is_writable')) {
            return wp_is_writable($directory);
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- Unit tests can run without WordPress; production uses wp_is_writable() above.
        return is_writable($directory);
    }

    /**
     * @return RateLimitState
     */
    private static function emptyState(): array
    {
        return [
            'version' => 1,
            'last_pruned_at' => 0,
            'requests' => [],
            'logins' => [],
        ];
    }

    /**
     * @return RateLimitState
     */
    private static function stateFromJson(string $contents): array
    {
        $decoded = \ShieldX\Support\Json::decodeArray($contents);

        return self::stateFromValue($decoded);
    }

    /**
     * @param mixed $state
     * @return RateLimitState
     */
    private static function stateFromValue($state): array
    {
        if (!is_array($state)) {
            return self::emptyState();
        }

        return [
            'version' => 1,
            'last_pruned_at' => isset($state['last_pruned_at']) && is_numeric($state['last_pruned_at']) ? (int) $state['last_pruned_at'] : 0,
            'requests' => isset($state['requests']) && is_array($state['requests']) ? $state['requests'] : [],
            'logins' => isset($state['logins']) && is_array($state['logins']) ? $state['logins'] : [],
        ];
    }

    /**
     * @param RateLimitState $state
     */
    private function pruneState(array &$state, int $now): void
    {
        foreach ($state['requests'] as $key => $client) {
            if (!is_array($client)) {
                unset($state['requests'][$key]);
                continue;
            }

            $requestCutoff = $now - max($this->requestWindows($client));
            if (isset($client['wc_refresh'])) {
                $refresh = $this->requestEventState((array) $client['wc_refresh'], $now, false);
                if ($refresh['events'] || $refresh['request_overflow_count'] || $refresh['burst_overflow_count']) {
                    $client['wc_refresh'] = $refresh;
                } else {
                    unset($client['wc_refresh']);
                }
            }
            $eventState = $this->requestEventState($client, $now, false);
            $events = $eventState['events'];
            $lastSeen = (int) ($client['last_seen'] ?? 0);
            $lastLimited = (int) ($client['last_limited_at'] ?? 0);

            if (
                empty($events)
                && empty($client['wc_refresh'])
                && (int) $eventState['request_overflow_count'] === 0
                && (int) $eventState['burst_overflow_count'] === 0
                && $lastSeen < $requestCutoff
                && $lastLimited < $requestCutoff
            ) {
                unset($state['requests'][$key]);
                continue;
            }

            $state['requests'][$key] = array_merge($client, $eventState);
        }

        $loginCutoff = $now - $this->settings->loginWindowSeconds();
        foreach ($state['logins'] as $key => $identity) {
            if (!is_array($identity)) {
                unset($state['logins'][$key]);
                continue;
            }

            $failures = self::pruneTimestamps(self::timestampsFrom($identity['failures'] ?? []), $loginCutoff);
            $lockoutUntil = (int) ($identity['lockout_until'] ?? 0);
            $lastSeen = (int) ($identity['last_seen'] ?? 0);

            if (empty($failures) && $lockoutUntil <= $now && $lastSeen < $loginCutoff) {
                unset($state['logins'][$key]);
                continue;
            }

            $state['logins'][$key]['failures'] = $failures;
            if ($lockoutUntil <= $now) {
                $state['logins'][$key]['lockout_until'] = 0;
            }
        }

        $this->capState($state, '', '', $now);
    }

    /**
     * Keep pruning off the hot path for most requests. Each shard prunes at most
     * once per interval, so traffic for one client no longer scans every client.
     *
     * @param RateLimitState $state
     */
    private function maybePruneState(array &$state, int $now): void
    {
        $lastPruned = (int) ($state['last_pruned_at'] ?? 0);
        if ($lastPruned > 0 && $lastPruned >= $now - self::PRUNE_INTERVAL_SECONDS) {
            return;
        }

        $this->pruneState($state, $now);
        $state['last_pruned_at'] = $now;
    }

    /**
     * @param RateLimitState $state
     */
    private function pruneRequestClient(array &$state, string $key, int $now): void
    {
        if (!isset($state['requests'][$key]) || !is_array($state['requests'][$key])) {
            return;
        }

        $state['requests'][$key] = array_merge(
            $state['requests'][$key],
            $this->requestEventState($state['requests'][$key], $now, false)
        );
    }

    /** @return array{int,int} */
    private function requestWindows(array $client): array
    {
        $profile = $client['profile'] ?? 'global';
        $profile = $profile === 'rest_search' ? 'search' : $profile;
        if (is_string($profile) && $profile !== 'global') {
            $settings = $this->settings->endpointProfile($profile);
            if ($settings['enabled']) {
                return [$settings['window_seconds'], $settings['burst_window_seconds']];
            }
        }

        return [$this->settings->requestWindowSeconds(), $this->settings->burstWindowSeconds()];
    }

    /**
     * Keep raw request timestamps bounded without under-counting a configured
     * limit above the in-memory timestamp budget. Overflowed timestamps move to
     * short time buckets which expire one by one, so a steady client below the
     * limit is not charged for requests that already left the window.
     *
     * @param array<string,mixed> $client
     * @return array{events:array<int,int>,request_overflow_count:int,request_overflow_until:int,request_overflow_buckets:array<int,int>,burst_overflow_count:int,burst_overflow_until:int,burst_overflow_buckets:array<int,int>}
     */
    private function requestEventState(array $client, int $now, bool $append, int $weight = 1): array
    {
        [$requestWindow, $burstWindow] = $this->requestWindows($client);
        $retentionWindow = max($requestWindow, $burstWindow);
        $events = self::pruneTimestamps(
            self::timestampsFrom($client['events'] ?? []),
            $now - $retentionWindow
        );
        $requestOverflow = self::requestOverflowState($client, 'request', $requestWindow, $now);
        $burstOverflow = self::requestOverflowState($client, 'burst', $burstWindow, $now);

        if ($append) {
            array_push($events, ...array_fill(0, $weight, $now));
            sort($events, SORT_NUMERIC);
        }

        if (count($events) > self::MAX_REQUEST_EVENTS_PER_CLIENT) {
            $overflowCount = count($events) - self::MAX_REQUEST_EVENTS_PER_CLIENT;
            $discarded = array_slice($events, 0, $overflowCount);
            $events = array_slice($events, -self::MAX_REQUEST_EVENTS_PER_CLIENT);

            foreach ($discarded as $timestamp) {
                $requestOverflow = self::addRequestOverflow($requestOverflow, $timestamp, $requestWindow, $now, self::MAX_REQUEST_OVERFLOW_BUCKETS);
                $burstOverflow = self::addRequestOverflow($burstOverflow, $timestamp, $burstWindow, $now, self::MAX_BURST_OVERFLOW_BUCKETS);
            }
        }

        return [
            'events' => $events,
            'request_overflow_count' => (int) $requestOverflow['count'],
            'request_overflow_until' => (int) $requestOverflow['until'],
            'request_overflow_buckets' => $requestOverflow['buckets'],
            'burst_overflow_count' => (int) $burstOverflow['count'],
            'burst_overflow_until' => (int) $burstOverflow['until'],
            'burst_overflow_buckets' => $burstOverflow['buckets'],
        ];
    }

    /**
     * @param array<string,mixed> $client
     * @return array{count:int,until:int,buckets:array<int,int>}
     */
    private static function requestOverflowState(array $client, string $prefix, int $windowSeconds, int $now): array
    {
        $stored = $client[$prefix . '_overflow_buckets'] ?? null;
        if (!is_array($stored)) {
            // State written before buckets existed keeps its original expiry.
            $count = max(0, (int) ($client[$prefix . '_overflow_count'] ?? 0));
            $until = max(0, (int) ($client[$prefix . '_overflow_until'] ?? 0));
            $stored = $count > 0 ? [$until - $windowSeconds => $count] : [];
        }

        $overflow = ['count' => 0, 'until' => 0, 'buckets' => []];
        foreach ($stored as $newest => $count) {
            $newest = (int) $newest;
            $count = is_numeric($count) ? (int) $count : 0;
            if ($count < 1 || $newest < $now - $windowSeconds) {
                continue;
            }
            $overflow['buckets'][$newest] = $count;
            $overflow['count'] = $count > PHP_INT_MAX - $overflow['count'] ? PHP_INT_MAX : $overflow['count'] + $count;
            $overflow['until'] = max($overflow['until'], $newest > PHP_INT_MAX - $windowSeconds ? PHP_INT_MAX : $newest + $windowSeconds);
        }

        return $overflow;
    }

    /**
     * Buckets are keyed by the last second they cover, so a request is never
     * forgotten early and is kept at most one bucket length too long.
     *
     * @param array{count:int,until:int,buckets:array<int,int>} $overflow
     * @return array{count:int,until:int,buckets:array<int,int>}
     */
    private static function addRequestOverflow(array $overflow, int $timestamp, int $windowSeconds, int $now, int $maxBuckets): array
    {
        if ($timestamp < $now - $windowSeconds) {
            return $overflow;
        }

        $length = max(1, (int) ceil($windowSeconds / $maxBuckets));
        $newest = $timestamp > PHP_INT_MAX - $length - $windowSeconds
            ? PHP_INT_MAX - $windowSeconds
            : intdiv($timestamp, $length) * $length + $length - 1;
        $overflow['buckets'][$newest] = min(PHP_INT_MAX - 1, $overflow['buckets'][$newest] ?? 0) + 1;

        return [
            'count' => min(PHP_INT_MAX - 1, $overflow['count']) + 1,
            'until' => max($overflow['until'], $newest + $windowSeconds),
            'buckets' => $overflow['buckets'],
        ];
    }

    /**
     * @param RateLimitState $state
     */
    private function pruneLoginIdentity(array &$state, string $key, int $now): void
    {
        if (!isset($state['logins'][$key]) || !is_array($state['logins'][$key])) {
            return;
        }

        $state['logins'][$key]['failures'] = self::pruneTimestamps(
            self::timestampsFrom($state['logins'][$key]['failures'] ?? []),
            $now - $this->settings->loginWindowSeconds()
        );

        if ((int) ($state['logins'][$key]['lockout_until'] ?? 0) <= $now) {
            $state['logins'][$key]['lockout_until'] = 0;
        }
    }

    /**
     * @param array<int,array{key:string,ip:string,username:string,bucket:string}> $identities
     * @return array{storage_ready:bool,locked:bool,retry_after:int,failures:int}
     */
    private function loginStatusForIdentities(array $identities, int $now): array
    {
        $result = [
            'storage_ready' => true,
            'locked' => false,
            'retry_after' => 0,
            'failures' => 0,
        ];

        foreach ($identities as $identity) {
            $status = $this->withState(function (array &$state, bool $writable) use ($identity, $now): array {
                $this->maybePruneState($state, $now);
                $this->pruneLoginIdentity($state, $identity['key'], $now);

                $entry = isset($state['logins'][$identity['key']]) && is_array($state['logins'][$identity['key']])
                    ? $state['logins'][$identity['key']]
                    : [];
                $failures = self::timestampsFrom($entry['failures'] ?? []);
                $lockoutUntil = (int) ($entry['lockout_until'] ?? 0);
                $locked = $lockoutUntil > $now;

                return [
                    'storage_ready' => $writable,
                    'locked' => $locked,
                    'retry_after' => $locked ? max(1, $lockoutUntil - $now) : 0,
                    'failures' => count($failures),
                ];
            }, 'logins', $this->loginShardKey($identity));

            $isHardLockBucket = ($identity['bucket'] ?? '') !== 'username';
            if (!$isHardLockBucket && $status['failures'] > 3 * $this->settings->loginFailureLimit()) {
                $result['pressure_delay'] = min(8, 2 + (int) floor(($status['failures'] - 1 - 3 * $this->settings->loginFailureLimit()) / $this->settings->loginFailureLimit()));
            }
            $result['storage_ready'] = $result['storage_ready'] && !empty($status['storage_ready']);
            $result['locked'] = $result['locked'] || ($isHardLockBucket && !empty($status['locked']));
            $result['retry_after'] = $isHardLockBucket ? max($result['retry_after'], (int) ($status['retry_after'] ?? 0)) : $result['retry_after'];
            $result['failures'] = $isHardLockBucket ? max($result['failures'], (int) ($status['failures'] ?? 0)) : $result['failures'];
        }

        return $result;
    }

    /**
     * @param array<int,array{key:string,ip:string,username:string,bucket:string}> $identities
     * @return array{storage_ready:bool,locked:bool,new_lockout:bool,retry_after:int,failures:int}
     */
    private function recordLoginFailureForIdentities(array $identities, int $now): array
    {
        $result = [
            'storage_ready' => true,
            'locked' => false,
            'new_lockout' => false,
            'retry_after' => 0,
            'failures' => 0,
        ];

        foreach ($identities as $identity) {
            $record = $this->withState(function (array &$state, bool $writable) use ($identity, $now): array {
                $this->maybePruneState($state, $now);
                $this->pruneLoginIdentity($state, $identity['key'], $now);

                $entry = isset($state['logins'][$identity['key']]) && is_array($state['logins'][$identity['key']])
                    ? $state['logins'][$identity['key']]
                    : [
                        'ip' => $identity['ip'],
                        'username' => $identity['username'],
                        'bucket' => $identity['bucket'],
                        'failures' => [],
                        'lockout_until' => 0,
                        'last_seen' => 0,
                    ];

                $failures = self::timestampsFrom($entry['failures'] ?? []);
                $failures[] = $now;
                $failures = self::pruneTimestamps($failures, $now - $this->settings->loginWindowSeconds());
                $wasLocked = (int) ($entry['lockout_until'] ?? 0) > $now;
                $lockoutUntil = $wasLocked ? (int) $entry['lockout_until'] : 0;
                $newLockout = false;

                $reportedFailures = count($failures);
                $lastReported = (int) ($entry['pressure_reported'] ?? 0);
                $report = $identity['bucket'] === 'username' && $reportedFailures > 3 * $this->settings->loginFailureLimit()
                    && $now - $lastReported >= $this->settings->loginWindowSeconds();
                if (($identity['bucket'] ?? '') !== 'username' && !$wasLocked && count($failures) >= $this->settings->loginFailureLimit()) {
                    $lockoutUntil = $now + $this->settings->loginLockoutSeconds();
                    $newLockout = true;
                    $failures = [];
                }

                $state['logins'][$identity['key']] = [
                    'ip' => $identity['ip'],
                    'username' => $identity['username'],
                    'bucket' => $identity['bucket'],
                    'failures' => $failures,
                    'pressure_reported' => $report ? $now : $lastReported,
                    'lockout_until' => $lockoutUntil,
                    'last_seen' => $now,
                ];

                return [
                    'storage_ready' => $writable,
                    'locked' => $lockoutUntil > $now,
                    'new_lockout' => $newLockout,
                    'retry_after' => $lockoutUntil > $now ? max(1, $lockoutUntil - $now) : 0,
                    'failures' => $reportedFailures,
                    'report_pressure' => $report,
                ];
            }, 'logins', $this->loginShardKey($identity));

            $isHardLockBucket = ($identity['bucket'] ?? '') !== 'username';
            if (!empty($record['report_pressure']) && $this->logger) {
                $this->logger->warning('login.username_pressure', ['username' => $identity['username']]);
            }
            $result['storage_ready'] = $result['storage_ready'] && !empty($record['storage_ready']);
            $result['locked'] = $result['locked'] || ($isHardLockBucket && !empty($record['locked']));
            $result['new_lockout'] = $result['new_lockout'] || ($isHardLockBucket && !empty($record['new_lockout']));
            $result['retry_after'] = $isHardLockBucket ? max($result['retry_after'], (int) ($record['retry_after'] ?? 0)) : $result['retry_after'];
            $result['failures'] = max($result['failures'], (int) ($record['failures'] ?? 0));
        }

        return $result;
    }

    /**
     * @param RateLimitState $state
     */
    private function capState(array &$state, string $protectedScope = '', string $protectedKey = '', int $now = 0): void
    {
        $now = $now > 0 ? $now : time();

        if (count($state['requests']) > self::MAX_TRACKED_REQUEST_CLIENTS_PER_SHARD) {
            $state['requests'] = $this->capEntries(
                $state['requests'],
                self::MAX_TRACKED_REQUEST_CLIENTS_PER_SHARD,
                $protectedScope === 'requests' ? $protectedKey : '',
                false,
                $now
            );
        }

        if (count($state['logins']) > self::MAX_TRACKED_LOGIN_IDENTITIES_PER_SHARD) {
            $state['logins'] = $this->capEntries(
                $state['logins'],
                self::MAX_TRACKED_LOGIN_IDENTITIES_PER_SHARD,
                $protectedScope === 'logins' ? $protectedKey : '',
                true,
                $now
            );
        }
    }

    /**
     * @param array<string,array<string,mixed>> $entries
     * @return array<string,array<string,mixed>>
     */
    private function capEntries(array $entries, int $limit, string $protectedKey, bool $preserveLockout, int $now): array
    {
        uksort($entries, function (string $leftKey, string $rightKey) use ($entries, $protectedKey, $preserveLockout, $now): int {
            $priority = $this->compareEntryPriority(
                $entries[$leftKey],
                $entries[$rightKey],
                $preserveLockout,
                $now
            );
            if ($priority !== 0) {
                return $priority;
            }

            $leftProtected = $protectedKey !== '' && $leftKey === $protectedKey;
            $rightProtected = $protectedKey !== '' && $rightKey === $protectedKey;
            if ($leftProtected !== $rightProtected) {
                return $leftProtected ? -1 : 1;
            }

            return strcmp($leftKey, $rightKey);
        });

        return array_slice($entries, 0, max(0, $limit), true);
    }

    /**
     * @param array<string,mixed> $left
     * @param array<string,mixed> $right
     */
    private function compareEntryPriority(array $left, array $right, bool $preserveLockout, int $now): int
    {
        $leftPriority = $preserveLockout
            ? $this->loginEntryPriority($left, $now)
            : $this->requestEntryPriority($left, $now);
        $rightPriority = $preserveLockout
            ? $this->loginEntryPriority($right, $now)
            : $this->requestEntryPriority($right, $now);

        foreach ($leftPriority as $index => $value) {
            if ($value !== $rightPriority[$index]) {
                return $rightPriority[$index] <=> $value;
            }
        }

        return 0;
    }

    /**
     * @param array<string,mixed> $entry
     * @return array<int,int>
     */
    private function requestEntryPriority(array $entry, int $now): array
    {
        [$requestWindow, $burstWindow] = $this->requestWindows($entry);
        $window = max($requestWindow, $burstWindow);
        $events = self::pruneTimestamps(self::timestampsFrom($entry['events'] ?? []), $now - $window);
        $requestOverflow = self::requestOverflowState($entry, 'request', $requestWindow, $now);
        $burstOverflow = self::requestOverflowState($entry, 'burst', $burstWindow, $now);
        $activeEvents = count($events) + max(
            (int) $requestOverflow['count'],
            (int) $burstOverflow['count']
        );
        if (isset($entry['wc_refresh'])) {
            $refresh = $this->requestEventState((array) $entry['wc_refresh'], $now, false);
            $activeEvents += count($refresh['events']) + max($refresh['request_overflow_count'], $refresh['burst_overflow_count']);
        }
        $lastLimited = (int) ($entry['last_limited_at'] ?? 0);
        $limited = $lastLimited >= $now - $window;

        return [
            $limited ? 1 : 0,
            $activeEvents > 0 ? 1 : 0,
            $activeEvents,
            $limited ? $lastLimited : 0,
            (int) ($entry['last_seen'] ?? 0),
        ];
    }

    /**
     * @param array<string,mixed> $entry
     * @return array<int,int>
     */
    private function loginEntryPriority(array $entry, int $now): array
    {
        $failures = self::pruneTimestamps(
            self::timestampsFrom($entry['failures'] ?? []),
            $now - $this->settings->loginWindowSeconds()
        );
        $lockoutUntil = (int) ($entry['lockout_until'] ?? 0);
        $locked = $lockoutUntil > $now;

        return [
            $locked ? 1 : 0,
            count($failures) > 0 ? 1 : 0,
            count($failures),
            $locked ? $lockoutUntil : 0,
            (int) ($entry['last_seen'] ?? 0),
        ];
    }

    /**
     * @param mixed $values
     * @return array<int,int>
     */
    private static function timestampsFrom($values): array
    {
        if (!is_array($values)) {
            return [];
        }

        $timestamps = [];
        foreach ($values as $value) {
            if (is_numeric($value)) {
                $timestamps[] = (int) $value;
            }
        }

        sort($timestamps);

        return $timestamps;
    }

    /**
     * @param array<int,int> $timestamps
     * @return array<int,int>
     */
    private static function pruneTimestamps(array $timestamps, int $cutoff): array
    {
        return array_values(array_filter($timestamps, static function (int $timestamp) use ($cutoff): bool {
            return $timestamp >= $cutoff;
        }));
    }

    /**
     * @param array<int,int> $events
     */
    private static function retryAfter(array $events, int $windowSeconds, int $now): int
    {
        if (empty($events)) {
            return 1;
        }

        $oldest = min($events);

        return max(1, ($oldest + $windowSeconds) - $now + 1);
    }

    /**
     * Seconds until the given number of the oldest requests has left the window.
     *
     * @param array<int,int> $buckets Newest time => number of older requests.
     * @param array<int,int> $events
     */
    private static function secondsUntilExpired(array $buckets, array $events, int $number, int $windowSeconds, int $now): int
    {
        ksort($buckets, SORT_NUMERIC);
        foreach ($buckets as $newest => $count) {
            $number -= $count;
            if ($number <= 0) {
                return max(1, $newest + $windowSeconds - $now + 1);
            }
        }
        sort($events, SORT_NUMERIC);

        return max(1, ($events[$number - 1] ?? $now) + $windowSeconds - $now + 1);
    }

    /**
     * @param array<int,int> $events
     */
    private static function retryAfterWithOverflow(array $events, int $overflowCount, int $overflowUntil, int $windowSeconds, int $now): int
    {
        $retryAfter = self::retryAfter($events, $windowSeconds, $now);

        if ($overflowCount > 0 && $overflowUntil >= $now) {
            $retryAfter = max($retryAfter, max(1, $overflowUntil - $now + 1));
        }

        return $retryAfter;
    }

    private function loginShardKey(array $identity): string
    {
        // APCu cannot enumerate a site's shards. Keep paired lockouts with the IP for clearIp().
        if ($identity['bucket'] === 'combined' && $identity['ip'] !== 'unknown' && $this->apcuAvailable()) {
            return hash('sha256', 'ip|' . $identity['ip']);
        }

        return $identity['key'];
    }

    /**
     * IP and combined buckets can lock. Username-only pressure triggers step-up.
     *
     * @return array<int,array{key:string,ip:string,username:string,bucket:string}>
     */
    private function loginIdentities(string $ip, string $username): array
    {
        $normalizedIp = self::normalizeIp($ip);
        $normalizedUser = self::normalizeUsername($username);

        $identities = [
            [
                'key' => hash('sha256', 'combined|' . $normalizedIp . '|' . $normalizedUser),
                'ip' => $normalizedIp,
                'username' => $normalizedUser,
                'bucket' => 'combined',
            ],
        ];

        if ($normalizedIp !== 'unknown') {
            $identities[] = [
                'key' => hash('sha256', 'ip|' . $normalizedIp),
                'ip' => $normalizedIp,
                'username' => '*',
                'bucket' => 'ip',
            ];
        }

        $identities[] = [
            'key' => hash('sha256', 'username|' . $normalizedUser),
            'ip' => '*',
            'username' => $normalizedUser,
            'bucket' => 'username',
        ];

        return $identities;
    }

    private static function normalizeUsername(string $username): string
    {
        $username = strtolower(trim($username));

        if (function_exists('sanitize_user')) {
            $username = sanitize_user($username, true);
        } else {
            $username = (string) preg_replace('/[^a-z0-9_.@-]/', '', $username);
        }

        return $username !== '' ? $username : 'unknown';
    }
}
