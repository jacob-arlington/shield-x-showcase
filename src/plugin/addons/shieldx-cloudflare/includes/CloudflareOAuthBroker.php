<?php

declare(strict_types=1);

namespace ShieldXCloudflare;

defined('ABSPATH') || exit;

/**
 * Bridges the public Cloudflare OAuth callback to an individual WordPress site.
 *
 * The broker holds an authorization code only long enough to hand it to the
 * originating site. PKCE verification and the token exchange remain on that
 * site, so the broker never stores an access or refresh token.
 */
final class CloudflareOAuthBroker
{
    // The public OAuth relay is configured for released SHIELD-X builds.
    // A development override can be supplied only through the named constant.
    private const DEFAULT_ORIGIN = 'https://connect.xerotact.com';
    private const START_PATH = '/cloudflare/start';
    private const CALLBACK_PATH = '/cloudflare/callback';
    private const REDEEM_PATH = '/cloudflare/redeem';

    /** @var array<string,mixed>|null */
    private $configuration;

    /** @var callable|null */
    private $requester;

    /**
     * @param array<string,mixed>|null $configuration
     */
    public function __construct(?array $configuration = null, ?callable $requester = null)
    {
        $this->configuration = $configuration;
        $this->requester = $requester;
    }

    /**
     * @return array{configured:bool,origin:string}
     */
    public function config(): array
    {
        $configuration = $this->configuration;
        if ($configuration === null) {
            $configuration = [
                'origin' => defined('SHIELDX_CLOUDFLARE_OAUTH_BROKER_ORIGIN')
                    ? constant('SHIELDX_CLOUDFLARE_OAUTH_BROKER_ORIGIN')
                    : self::DEFAULT_ORIGIN,
            ];
            if (function_exists('apply_filters')) {
                $filtered = apply_filters('shieldx_cloudflare_oauth_broker_configuration', $configuration);
                $configuration = is_array($filtered) ? $filtered : $configuration;
            }
        }

        $origin = isset($configuration['origin']) && is_scalar($configuration['origin'])
            ? rtrim(trim((string) $configuration['origin']), '/')
            : '';

        return [
            'configured' => $this->validOrigin($origin),
            'origin' => $this->validOrigin($origin) ? $origin : '',
        ];
    }

    public function callbackUrl(): string
    {
        $config = $this->config();

        return !empty($config['configured']) ? $config['origin'] . self::CALLBACK_PATH : '';
    }

    /**
     * @param array<string,mixed> $authorization
     * @return array{ok:bool,url:string,message:string}
     */
    public function startUrl(array $authorization, string $siteCallbackUrl): array
    {
        $config = $this->config();
        $state = isset($authorization['state']) && is_scalar($authorization['state']) ? trim((string) $authorization['state']) : '';
        $challenge = isset($authorization['code_challenge']) && is_scalar($authorization['code_challenge']) ? trim((string) $authorization['code_challenge']) : '';
        $scopes = isset($authorization['scopes']) && is_array($authorization['scopes']) ? $authorization['scopes'] : [];
        $scopes = $this->normalizeScopes($scopes);

        if (empty($config['configured']) || !$this->validState($state) || !$this->validChallenge($challenge) || !$this->validSiteCallbackUrl($siteCallbackUrl) || $scopes === []) {
            return $this->failure('Cloudflare Easy Setup relay is unavailable.');
        }

        $query = http_build_query([
            'state' => $state,
            'code_challenge' => $challenge,
            'return_url' => $siteCallbackUrl,
            'scope' => implode(' ', $scopes),
        ], '', '&', PHP_QUERY_RFC3986);

        return ['ok' => true, 'url' => $config['origin'] . self::START_PATH . '?' . $query, 'message' => ''];
    }

    /**
     * @return array{ok:bool,code:string,message:string}
     */
    public function redeem(string $ticket, string $state): array
    {
        $config = $this->config();
        $ticket = trim($ticket);
        $state = trim($state);
        if (empty($config['configured']) || !$this->validTicket($ticket) || !$this->validState($state)) {
            return $this->redeemFailure('Cloudflare authorization relay could not be verified.');
        }

        $url = $config['origin'] . self::REDEEM_PATH . '?' . http_build_query([
            'ticket' => $ticket,
            'state' => $state,
        ], '', '&', PHP_QUERY_RFC3986);
        $args = [
            'method' => 'GET',
            'timeout' => 15,
            'redirection' => 0,
            'reject_unsafe_urls' => true,
            'sslverify' => true,
            'headers' => [
                'Accept' => 'application/json',
                'User-Agent' => 'SHIELD-X Cloudflare/' . SHIELDX_CLOUDFLARE_VERSION,
            ],
        ];

        try {
            $response = $this->requester ? call_user_func($this->requester, $url, $args) : $this->wordPressRequest($url, $args);
        } catch (\Throwable $error) {
            return $this->redeemFailure('Cloudflare authorization relay could not be reached.');
        }
        if (function_exists('is_wp_error') && is_wp_error($response)) {
            return $this->redeemFailure('Cloudflare authorization relay could not be reached.');
        }
        if (!is_array($response)) {
            return $this->redeemFailure('Cloudflare authorization relay returned an invalid response.');
        }
        $status = isset($response['response']['code']) ? (int) $response['response']['code'] : (int) ($response['status'] ?? 0);
        $payload = isset($response['body']) ? json_decode((string) $response['body'], true) : [];
        $code = is_array($payload) && isset($payload['code']) && is_scalar($payload['code']) ? trim((string) $payload['code']) : '';
        if ($status !== 200 || !$this->validCode($code)) {
            return $this->redeemFailure('Cloudflare authorization relay could not verify this connection. Start Easy Setup again.');
        }

        return ['ok' => true, 'code' => $code, 'message' => ''];
    }

    public function isStartUrl(string $url): bool
    {
        $config = $this->config();

        return !empty($config['configured']) && strpos($url, $config['origin'] . self::START_PATH . '?') === 0;
    }

    /**
     * @param mixed $scopes
     * @return array<int,string>
     */
    private function normalizeScopes($scopes): array
    {
        if (!is_array($scopes)) {
            return [];
        }

        $clean = [];
        foreach ($scopes as $scope) {
            if (!is_scalar($scope)) {
                continue;
            }
            $scope = trim((string) $scope);
            if (preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$/', $scope) === 1) {
                $clean[$scope] = $scope;
            }
        }

        return array_values($clean);
    }

    private function validOrigin(string $origin): bool
    {
        $parts = function_exists('wp_parse_url') ? wp_parse_url($origin) : parse_url($origin);

        return is_array($parts)
            && strtolower((string) ($parts['scheme'] ?? '')) === 'https'
            && !empty($parts['host'])
            && empty($parts['user'])
            && empty($parts['pass'])
            && empty($parts['query'])
            && empty($parts['fragment'])
            && (($parts['path'] ?? '') === '' || ($parts['path'] ?? '') === '/');
    }

    private function validSiteCallbackUrl(string $url): bool
    {
        $parts = function_exists('wp_parse_url') ? wp_parse_url($url) : parse_url($url);
        if (!is_array($parts)
            || strtolower((string) ($parts['scheme'] ?? '')) !== 'https'
            || empty($parts['host'])
            || !empty($parts['user'])
            || !empty($parts['pass'])
            || !empty($parts['fragment'])
            || !isset($parts['path'])
            || substr((string) $parts['path'], -strlen('/wp-admin/admin-post.php')) !== '/wp-admin/admin-post.php') {
            return false;
        }
        $query = [];
        parse_str((string) ($parts['query'] ?? ''), $query);

        return isset($query['action'])
            && is_string($query['action'])
            && $query['action'] === 'shieldx_cloudflare_oauth_callback';
    }

    private function validState(string $value): bool
    {
        return preg_match('/^[A-Za-z0-9_-]{32,128}$/', $value) === 1;
    }

    private function validChallenge(string $value): bool
    {
        return preg_match('/^[A-Za-z0-9_-]{43,128}$/', $value) === 1;
    }

    private function validTicket(string $value): bool
    {
        return preg_match('/^[A-Za-z0-9_-]{43,128}$/', $value) === 1;
    }

    private function validCode(string $value): bool
    {
        return strlen($value) >= 8 && strlen($value) <= 2048 && preg_match('/[\x00-\x1F\x7F]/', $value) !== 1;
    }

    /**
     * @param array<string,mixed> $args
     * @return mixed
     */
    private function wordPressRequest(string $url, array $args)
    {
        if (!function_exists('wp_remote_get')) {
            return null;
        }

        return wp_remote_get($url, $args);
    }

    /**
     * @return array{ok:bool,url:string,message:string}
     */
    private function failure(string $message): array
    {
        return ['ok' => false, 'url' => '', 'message' => $message];
    }

    /**
     * @return array{ok:bool,code:string,message:string}
     */
    private function redeemFailure(string $message): array
    {
        return ['ok' => false, 'code' => '', 'message' => $message];
    }
}
