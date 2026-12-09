<?php

declare(strict_types=1);

namespace ShieldXCloudflare;

defined('ABSPATH') || exit;

/**
 * Handles the public-client OAuth flow used by the Cloudflare connection UI.
 *
 * A distributable WordPress extension must not contain an OAuth client secret.
 * The configured Cloudflare client therefore uses Authorization Code + PKCE.
 */
final class CloudflareOAuth
{
    private const AUTHORIZATION_ENDPOINT = 'https://dash.cloudflare.com/oauth2/auth';
    private const TOKEN_ENDPOINT = 'https://dash.cloudflare.com/oauth2/token';
    private const STATE_PREFIX = 'shieldx_cf_oauth_';
    private const STATE_TTL_SECONDS = 600;
    private const DEFAULT_CLIENT_ID = 'ee5e1e0bbc7b25602eb06b47e451f4e1';
    private const DEFAULT_SCOPES = [
        'zone.read',
        'zone-settings.read',
        'zone-settings.write',
        'zone-waf.read',
        'zone-waf.write',
        'account-rulesets.read',
        'account-rulesets.write',
        'cache-settings.read',
        'cache-settings.write',
    ];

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

    public static function isConfigured(): bool
    {
        return (new self())->config()['configured'];
    }

    /**
     * @return array{configured:bool,client_id:string,scopes:array<int,string>}
     */
    public function config(): array
    {
        $configuration = $this->configuration;
        if ($configuration === null) {
            $configuration = [
                'client_id' => defined('SHIELDX_CLOUDFLARE_OAUTH_CLIENT_ID') ? constant('SHIELDX_CLOUDFLARE_OAUTH_CLIENT_ID') : self::DEFAULT_CLIENT_ID,
                'scopes' => defined('SHIELDX_CLOUDFLARE_OAUTH_SCOPES') ? constant('SHIELDX_CLOUDFLARE_OAUTH_SCOPES') : self::DEFAULT_SCOPES,
            ];
            if (function_exists('apply_filters')) {
                $filtered = apply_filters('shieldx_cloudflare_oauth_configuration', $configuration);
                $configuration = is_array($filtered) ? $filtered : $configuration;
            }
        }

        $clientId = isset($configuration['client_id']) && is_scalar($configuration['client_id']) ? trim((string) $configuration['client_id']) : '';
        $scopes = $this->normalizeScopes($configuration['scopes'] ?? []);
        $clientId = preg_match('/^[A-Za-z0-9._~-]{8,300}$/', $clientId) === 1 ? $clientId : '';

        return [
            'configured' => $clientId !== '' && $scopes !== [],
            'client_id' => $clientId,
            'scopes' => $scopes,
        ];
    }

    /**
     * @return array{ok:bool,url:string,state:string,code_challenge:string,scopes:array<int,string>,message:string}
     */
    public function authorizationRequest(int $userId, string $callbackUrl): array
    {
        $config = $this->config();
        if (!$config['configured']) {
            return $this->authorizationFailure('Cloudflare Easy Setup is not configured.');
        }
        if ($userId <= 0 || !$this->isSecureCallbackUrl($callbackUrl) || !function_exists('set_transient')) {
            return $this->authorizationFailure('Cloudflare Easy Setup could not start securely.');
        }

        try {
            $state = $this->base64Url(random_bytes(32));
            $pkce = $this->pkcePair();
        } catch (\Throwable $error) {
            return $this->authorizationFailure('Cloudflare Easy Setup could not start securely.');
        }
        if ($state === '' || $pkce['verifier'] === '' || $pkce['challenge'] === '') {
            return $this->authorizationFailure('Cloudflare Easy Setup could not start securely.');
        }

        $record = [
            'state_hash' => hash('sha256', $state),
            'user_id' => $userId,
            'callback_url' => $callbackUrl,
            'code_verifier' => $pkce['verifier'],
            'created_at' => time(),
        ];
        if (!set_transient($this->stateKey($state), $record, self::STATE_TTL_SECONDS)) {
            return $this->authorizationFailure('Cloudflare Easy Setup could not save its authorization state.');
        }

        $query = http_build_query([
            'response_type' => 'code',
            'client_id' => $config['client_id'],
            'redirect_uri' => $callbackUrl,
            'scope' => implode(' ', $config['scopes']),
            'state' => $state,
            'code_challenge' => $pkce['challenge'],
            'code_challenge_method' => 'S256',
        ], '', '&', PHP_QUERY_RFC3986);

        return [
            'ok' => true,
            'url' => self::AUTHORIZATION_ENDPOINT . '?' . $query,
            'state' => $state,
            'code_challenge' => $pkce['challenge'],
            'scopes' => $config['scopes'],
            'message' => '',
        ];
    }

    /**
     * @return array{ok:bool,record:array<string,mixed>,message:string}
     */
    public function consumeAuthorizationState(string $state, int $userId): array
    {
        $state = trim($state);
        if ($userId <= 0 || preg_match('/^[A-Za-z0-9_-]{32,128}$/', $state) !== 1 || !function_exists('get_transient')) {
            return $this->stateFailure();
        }

        $key = $this->stateKey($state);
        $record = get_transient($key);
        if (!is_array($record)
            || !isset($record['state_hash'], $record['user_id'], $record['callback_url'], $record['code_verifier'])
            || !is_string($record['state_hash'])
            || !hash_equals($record['state_hash'], hash('sha256', $state))
            || (int) $record['user_id'] !== $userId
            || !$this->isSecureCallbackUrl((string) $record['callback_url'])
            || !$this->validVerifier((string) $record['code_verifier'])) {
            return $this->stateFailure();
        }
        if (function_exists('delete_transient')) {
            delete_transient($key);
        }

        return ['ok' => true, 'record' => $record, 'message' => ''];
    }

    /**
     * @param array<string,mixed> $record
     * @return array{ok:bool,tokens:array<string,mixed>,message:string}
     */
    public function exchangeAuthorizationCode(string $code, array $record): array
    {
        $code = trim($code);
        $config = $this->config();
        if (!$config['configured'] || !$this->validCode($code) || !$this->isSecureCallbackUrl((string) ($record['callback_url'] ?? '')) || !$this->validVerifier((string) ($record['code_verifier'] ?? ''))) {
            return $this->tokenFailure('Cloudflare authorization could not be completed.');
        }

        return $this->tokenRequest([
            'grant_type' => 'authorization_code',
            'client_id' => $config['client_id'],
            'redirect_uri' => (string) $record['callback_url'],
            'code' => $code,
            'code_verifier' => (string) $record['code_verifier'],
        ]);
    }

    /**
     * @return array{ok:bool,tokens:array<string,mixed>,message:string}
     */
    public function refreshAccessToken(string $refreshToken): array
    {
        $refreshToken = trim($refreshToken);
        $config = $this->config();
        if (!$config['configured'] || !$this->validToken($refreshToken)) {
            return $this->tokenFailure('Cloudflare authorization needs to be connected again.');
        }

        $response = $this->tokenRequest([
            'grant_type' => 'refresh_token',
            'client_id' => $config['client_id'],
            'refresh_token' => $refreshToken,
        ]);
        if (!empty($response['ok']) && empty($response['tokens']['refresh_token'])) {
            $response['tokens']['refresh_token'] = $refreshToken;
        }

        return $response;
    }

    /**
     * @param array<string,string> $body
     * @return array{ok:bool,tokens:array<string,mixed>,message:string}
     */
    private function tokenRequest(array $body): array
    {
        $args = [
            'method' => 'POST',
            'timeout' => 15,
            'redirection' => 0,
            'reject_unsafe_urls' => true,
            'sslverify' => true,
            'headers' => [
                'Accept' => 'application/json',
                'Content-Type' => 'application/x-www-form-urlencoded',
            ],
            'body' => http_build_query($body, '', '&', PHP_QUERY_RFC3986),
        ];
        try {
            $response = $this->requester ? call_user_func($this->requester, self::TOKEN_ENDPOINT, $args) : $this->wordPressRequest($args);
        } catch (\Throwable $error) {
            return $this->tokenFailure('Cloudflare authorization could not be completed.');
        }

        if (function_exists('is_wp_error') && is_wp_error($response)) {
            return $this->tokenFailure('Cloudflare authorization could not be completed.');
        }
        if (!is_array($response)) {
            return $this->tokenFailure('Cloudflare authorization could not be completed.');
        }
        $status = isset($response['response']['code']) ? (int) $response['response']['code'] : (int) ($response['status'] ?? 0);
        $decoded = isset($response['body']) ? json_decode((string) $response['body'], true) : [];
        if ($status < 200 || $status >= 300 || !is_array($decoded) || !$this->validToken((string) ($decoded['access_token'] ?? ''))) {
            return $this->tokenFailure('Cloudflare authorization could not be completed.');
        }

        $refreshToken = isset($decoded['refresh_token']) && is_scalar($decoded['refresh_token']) ? trim((string) $decoded['refresh_token']) : '';
        if ($refreshToken !== '' && !$this->validToken($refreshToken)) {
            return $this->tokenFailure('Cloudflare authorization could not be completed.');
        }
        $expiresIn = isset($decoded['expires_in']) ? max(0, min(31536000, (int) $decoded['expires_in'])) : 0;
        $scope = isset($decoded['scope']) && is_scalar($decoded['scope']) ? $this->safeScope((string) $decoded['scope']) : '';

        return [
            'ok' => true,
            'tokens' => [
                'access_token' => trim((string) $decoded['access_token']),
                'refresh_token' => $refreshToken,
                'expires_at' => $expiresIn > 0 ? time() + $expiresIn : 0,
                'scope' => $scope,
            ],
            'message' => '',
        ];
    }

    /**
     * @param array<string,mixed> $args
     * @return mixed
     */
    private function wordPressRequest(array $args)
    {
        if (!function_exists('wp_remote_post')) {
            return null;
        }

        return wp_remote_post(self::TOKEN_ENDPOINT, $args);
    }

    /**
     * @param mixed $scopes
     * @return array<int,string>
     */
    private function normalizeScopes($scopes): array
    {
        if (is_string($scopes)) {
            $scopes = preg_split('/\s+/', trim($scopes)) ?: [];
        }
        if (!is_array($scopes)) {
            return [];
        }

        $normalized = [];
        foreach ($scopes as $scope) {
            if (!is_scalar($scope)) {
                continue;
            }
            $scope = trim((string) $scope);
            if (preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$/', $scope) === 1) {
                $normalized[$scope] = $scope;
            }
        }

        return array_values($normalized);
    }

    /**
     * @return array{verifier:string,challenge:string}
     */
    private function pkcePair(): array
    {
        for ($attempt = 0; $attempt < 8; $attempt++) {
            $verifier = $this->base64Url(random_bytes(64));
            $challenge = $this->base64Url(hash('sha256', $verifier, true));
            if ($this->validVerifier($verifier) && preg_match('/^[A-Za-z0-9]/', $challenge) === 1) {
                return ['verifier' => $verifier, 'challenge' => $challenge];
            }
        }

        return ['verifier' => '', 'challenge' => ''];
    }

    private function base64Url(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }

    private function stateKey(string $state): string
    {
        return self::STATE_PREFIX . hash('sha256', $state);
    }

    private function isSecureCallbackUrl(string $url): bool
    {
        $parts = function_exists('wp_parse_url') ? wp_parse_url($url) : parse_url($url);

        return is_array($parts)
            && isset($parts['scheme'], $parts['host'], $parts['path'])
            && strtolower((string) $parts['scheme']) === 'https'
            && (string) $parts['host'] !== ''
            && (string) $parts['path'] !== '';
    }

    private function validVerifier(string $value): bool
    {
        return preg_match('/^[A-Za-z0-9._~-]{43,128}$/', $value) === 1;
    }

    private function validCode(string $value): bool
    {
        return strlen($value) >= 8 && strlen($value) <= 2048 && preg_match('/[\x00-\x1F\x7F]/', $value) !== 1;
    }

    private function validToken(string $value): bool
    {
        return strlen($value) >= 8 && strlen($value) <= 4096 && preg_match('/[\x00-\x1F\x7F]/', $value) !== 1;
    }

    private function safeScope(string $scope): string
    {
        $scope = trim(strip_tags($scope));

        return function_exists('mb_substr') ? (string) mb_substr($scope, 0, 600) : substr($scope, 0, 600);
    }

    /**
     * @return array{ok:bool,url:string,state:string,code_challenge:string,scopes:array<int,string>,message:string}
     */
    private function authorizationFailure(string $message): array
    {
        return ['ok' => false, 'url' => '', 'state' => '', 'code_challenge' => '', 'scopes' => [], 'message' => $message];
    }

    /**
     * @return array{ok:bool,record:array<string,mixed>,message:string}
     */
    private function stateFailure(): array
    {
        return ['ok' => false, 'record' => [], 'message' => 'Cloudflare authorization expired or did not match this administrator session.'];
    }

    /**
     * @return array{ok:bool,tokens:array<string,mixed>,message:string}
     */
    private function tokenFailure(string $message): array
    {
        return ['ok' => false, 'tokens' => [], 'message' => $message];
    }
}
