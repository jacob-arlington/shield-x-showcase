<?php

declare(strict_types=1);

namespace ShieldXCloudflare;

use ShieldX\Support\CryptoBox;

defined('ABSPATH') || exit;

final class CloudflareSettings
{
    public const OPTION_NAME = 'shieldx_cloudflare_settings';
    public const PROFILE_BALANCED = 'balanced';
    private const ACCESS_TOKEN_CONTEXT = 'shieldx:cloudflare:access-token';
    private const REFRESH_TOKEN_CONTEXT = 'shieldx:cloudflare:refresh-token';

    /** @var array<string,mixed> */
    private $settings;

    /**
     * @param array<string,mixed> $settings
     */
    public function __construct(array $settings = [])
    {
        $this->settings = $this->normalize($settings);
    }

    public static function fromWordPress(): self
    {
        $stored = function_exists('get_option') ? get_option(self::OPTION_NAME, []) : [];

        return self::migrateLegacyTokens(new self(is_array($stored) ? $stored : []));
    }

    /**
     * @param array<string,mixed> $settings
     */
    public static function save(array $settings): self
    {
        $instance = new self($settings);
        if (function_exists('update_option')) {
            update_option(self::OPTION_NAME, $instance->all(), false);
        }

        return $instance;
    }

    /**
     * @param array<string,mixed> $connection
     * @return array{ok:bool,settings:CloudflareSettings,message:string}
     */
    public static function connect(array $connection, string $token, string $refreshToken = ''): array
    {
        $token = trim($token);
        if ($token === '') {
            return ['ok' => false, 'settings' => self::fromWordPress(), 'message' => 'Cloudflare credential is required.'];
        }
        if (!self::secretStorageReady()) {
            return ['ok' => false, 'settings' => self::fromWordPress(), 'message' => 'Encrypted secret storage is unavailable on this WordPress installation.'];
        }

        $encrypted = CryptoBox::protect($token, self::encryptionKey(), self::ACCESS_TOKEN_CONTEXT);
        if ($encrypted === '') {
            return ['ok' => false, 'settings' => self::fromWordPress(), 'message' => 'SHIELD-X could not encrypt the Cloudflare credential.'];
        }

        $refreshToken = trim($refreshToken);
        $encryptedRefreshToken = '';
        if ($refreshToken !== '') {
            $encryptedRefreshToken = CryptoBox::protect($refreshToken, self::encryptionKey(), self::REFRESH_TOKEN_CONTEXT);
            if ($encryptedRefreshToken === '') {
                return ['ok' => false, 'settings' => self::fromWordPress(), 'message' => 'SHIELD-X could not encrypt the Cloudflare refresh credential.'];
            }
        }

        $current = self::fromWordPress()->all();
        $current = array_merge($current, $connection, [
            'token' => $encrypted,
            'refresh_token' => $encryptedRefreshToken,
            'connected_at' => gmdate('c'),
            'connected_by' => function_exists('get_current_user_id') ? (int) get_current_user_id() : 0,
            'last_error' => '',
        ]);
        $settings = self::save($current);

        return ['ok' => true, 'settings' => $settings, 'message' => 'Cloudflare credential stored securely.'];
    }

    public static function disconnect(): void
    {
        if (function_exists('delete_option')) {
            delete_option(self::OPTION_NAME);
        }
    }

    /**
     * @return array{ready:bool,openssl:bool,salts:bool}
     */
    public static function secretStorageStatus(): array
    {
        $openssl = CryptoBox::isAvailable();
        $salts = function_exists('wp_salt') && (string) wp_salt('secure_auth') !== '';

        return [
            'ready' => $openssl && $salts,
            'openssl' => $openssl,
            'salts' => $salts,
        ];
    }

    public static function secretStorageReady(): bool
    {
        return !empty(self::secretStorageStatus()['ready']);
    }

    /**
     * @return array<string,mixed>
     */
    public function all(): array
    {
        return $this->settings;
    }

    public function connected(): bool
    {
        return $this->token() !== '';
    }

    public function token(): string
    {
        $stored = (string) ($this->settings['token'] ?? '');

        return $stored !== '' ? CryptoBox::reveal($stored, self::encryptionKey(), self::ACCESS_TOKEN_CONTEXT) : '';
    }

    public function tokenMask(): string
    {
        $token = $this->token();
        if ($token === '') {
            return '';
        }

        return str_repeat('•', 12) . substr($token, -4);
    }

    public function refreshToken(): string
    {
        $stored = (string) ($this->settings['refresh_token'] ?? '');

        return $stored !== '' ? CryptoBox::reveal($stored, self::encryptionKey(), self::REFRESH_TOKEN_CONTEXT) : '';
    }

    public function hasRefreshToken(): bool
    {
        return $this->refreshToken() !== '';
    }

    public function tokenExpiresAt(): int
    {
        return max(0, (int) ($this->settings['access_token_expires_at'] ?? 0));
    }

    public function needsOAuthRefresh(): bool
    {
        return $this->connectionType() === 'oauth'
            && $this->hasRefreshToken()
            && $this->tokenExpiresAt() > 0
            && $this->tokenExpiresAt() <= time() + 60;
    }

    public function oauthScope(): string
    {
        return (string) ($this->settings['oauth_scope'] ?? '');
    }

    public function connectionType(): string
    {
        return (string) ($this->settings['connection_type'] ?? 'zone');
    }

    public function zoneId(): string
    {
        return (string) ($this->settings['zone_id'] ?? '');
    }

    public function zoneName(): string
    {
        return (string) ($this->settings['zone_name'] ?? '');
    }

    public function hasSelectedZone(): bool
    {
        return $this->zoneId() !== '';
    }

    /**
     * @return array<string,bool>
     */
    public function controls(): array
    {
        return isset($this->settings['controls']) && is_array($this->settings['controls'])
            ? $this->settings['controls']
            : [];
    }

    public function controlEnabled(string $id): bool
    {
        $controls = $this->controls();

        return !empty($controls[$id]);
    }

    public function driftEnabled(): bool
    {
        return !empty($this->settings['drift_enabled']);
    }

    /**
     * @param array<int,array<string,mixed>> $zones
     */
    public function withZones(array $zones): self
    {
        $settings = $this->all();
        $settings['zones'] = self::sanitizeZones($zones);

        return self::save($settings);
    }

    /**
     * @return array<int,array<string,string>>
     */
    public function zones(): array
    {
        $zones = isset($this->settings['zones']) && is_array($this->settings['zones']) ? $this->settings['zones'] : [];

        return self::sanitizeZones($zones);
    }

    /**
     * @param array<string,mixed> $incoming
     */
    public function withSavedControls(array $incoming): self
    {
        $settings = $this->all();
        $settings['controls'] = [
            'browser_check' => !empty($incoming['browser_check']),
            'always_https' => !empty($incoming['always_https']),
            'sensitive_files' => !empty($incoming['sensitive_files']),
            'uploads_executables' => !empty($incoming['uploads_executables']),
            'xmlrpc_rate_limit' => !empty($incoming['xmlrpc_rate_limit']),
            'managed_rules' => !empty($incoming['managed_rules']),
            'cache_deception_armor' => !empty($incoming['cache_deception_armor']),
        ];
        $settings['drift_enabled'] = !empty($incoming['drift_enabled']);
        $settings['profile'] = self::PROFILE_BALANCED;

        return self::save($settings);
    }

    public function withZone(string $zoneId): self
    {
        $zoneId = self::sanitizeZoneId($zoneId);
        $settings = $this->all();
        $settings['zone_id'] = '';
        $settings['zone_name'] = '';
        foreach ($this->zones() as $zone) {
            if (($zone['id'] ?? '') === $zoneId) {
                $settings['zone_id'] = $zoneId;
                $settings['zone_name'] = (string) ($zone['name'] ?? '');
                break;
            }
        }

        return self::save($settings);
    }

    /**
     * @param array<string,mixed> $state
     */
    public function withAuditState(array $state): self
    {
        return self::save(array_merge($this->all(), $state));
    }

    /**
     * @param array<string,mixed> $tokens
     */
    public function withOAuthTokens(array $tokens): self
    {
        $accessToken = isset($tokens['access_token']) && is_scalar($tokens['access_token']) ? trim((string) $tokens['access_token']) : '';
        if ($accessToken === '' || !self::secretStorageReady()) {
            return $this;
        }
        $encryptedAccessToken = CryptoBox::protect($accessToken, self::encryptionKey(), self::ACCESS_TOKEN_CONTEXT);
        if ($encryptedAccessToken === '') {
            return $this;
        }

        $settings = $this->all();
        $settings['token'] = $encryptedAccessToken;
        $settings['connection_type'] = 'oauth';
        $settings['access_token_expires_at'] = self::unixTimestamp($tokens['expires_at'] ?? 0);
        $settings['oauth_scope'] = self::text((string) ($tokens['scope'] ?? $settings['oauth_scope']), 600);
        if (isset($tokens['refresh_token']) && is_scalar($tokens['refresh_token']) && trim((string) $tokens['refresh_token']) !== '') {
            $encryptedRefreshToken = CryptoBox::protect(trim((string) $tokens['refresh_token']), self::encryptionKey(), self::REFRESH_TOKEN_CONTEXT);
            if ($encryptedRefreshToken === '') {
                return $this;
            }
            $settings['refresh_token'] = $encryptedRefreshToken;
        }
        $settings['last_error'] = '';

        return self::save($settings);
    }

    private static function encryptionKey(): string
    {
        return function_exists('wp_salt') ? (string) wp_salt('secure_auth') : '';
    }

    private static function migrateLegacyTokens(self $instance): self
    {
        $settings = $instance->all();
        $changed = false;
        foreach ([
            'token' => self::ACCESS_TOKEN_CONTEXT,
            'refresh_token' => self::REFRESH_TOKEN_CONTEXT,
        ] as $field => $context) {
            $stored = (string) ($settings[$field] ?? '');
            if (!CryptoBox::isV2($stored)) {
                continue;
            }
            $plaintext = CryptoBox::reveal($stored, self::encryptionKey());
            $migrated = $plaintext !== ''
                ? CryptoBox::protect($plaintext, self::encryptionKey(), $context)
                : '';
            if ($migrated === '') {
                continue;
            }
            $settings[$field] = $migrated;
            $changed = true;
        }

        if (!$changed) {
            return $instance;
        }

        $updated = new self($settings);
        if (function_exists('update_option')) {
            update_option(self::OPTION_NAME, $updated->all(), false);
        }

        return $updated;
    }

    /**
     * @param array<string,mixed> $settings
     * @return array<string,mixed>
     */
    private function normalize(array $settings): array
    {
        $controls = isset($settings['controls']) && is_array($settings['controls']) ? $settings['controls'] : [];
        $token = trim((string) ($settings['token'] ?? ''));
        $connectionType = (string) ($settings['connection_type'] ?? 'zone');

        return [
            'version' => 2,
            'profile' => self::PROFILE_BALANCED,
            'connection_type' => in_array($connectionType, ['zone', 'account', 'oauth'], true) ? $connectionType : 'zone',
            'token' => CryptoBox::isProtected($token) ? $token : '',
            'refresh_token' => CryptoBox::isProtected((string) ($settings['refresh_token'] ?? '')) ? (string) $settings['refresh_token'] : '',
            'access_token_expires_at' => self::unixTimestamp($settings['access_token_expires_at'] ?? 0),
            'oauth_scope' => self::text((string) ($settings['oauth_scope'] ?? ''), 600),
            'zone_id' => self::sanitizeZoneId((string) ($settings['zone_id'] ?? '')),
            'zone_name' => self::text((string) ($settings['zone_name'] ?? ''), 253),
            'zones' => self::sanitizeZones(isset($settings['zones']) && is_array($settings['zones']) ? $settings['zones'] : []),
            'controls' => [
                'browser_check' => array_key_exists('browser_check', $controls) ? !empty($controls['browser_check']) : true,
                'always_https' => array_key_exists('always_https', $controls) ? !empty($controls['always_https']) : true,
                'sensitive_files' => array_key_exists('sensitive_files', $controls) ? !empty($controls['sensitive_files']) : true,
                'uploads_executables' => array_key_exists('uploads_executables', $controls) ? !empty($controls['uploads_executables']) : true,
                'xmlrpc_rate_limit' => !empty($controls['xmlrpc_rate_limit']),
                'managed_rules' => array_key_exists('managed_rules', $controls) ? !empty($controls['managed_rules']) : true,
                'cache_deception_armor' => !empty($controls['cache_deception_armor']),
            ],
            'drift_enabled' => !empty($settings['drift_enabled']),
            'connected_at' => self::timestamp((string) ($settings['connected_at'] ?? '')),
            'connected_by' => max(0, (int) ($settings['connected_by'] ?? 0)),
            'last_audit_at' => self::timestamp((string) ($settings['last_audit_at'] ?? '')),
            'last_audit_status' => self::text((string) ($settings['last_audit_status'] ?? ''), 40),
            'last_error' => self::text((string) ($settings['last_error'] ?? ''), 300),
        ];
    }

    private static function sanitizeZoneId(string $zoneId): string
    {
        $zoneId = strtolower(trim($zoneId));

        return preg_match('/^[a-f0-9]{32}$/', $zoneId) === 1 ? $zoneId : '';
    }

    /**
     * @param array<int,array<string,mixed>> $zones
     * @return array<int,array<string,string>>
     */
    private static function sanitizeZones(array $zones): array
    {
        $clean = [];
        foreach ($zones as $zone) {
            if (!is_array($zone)) {
                continue;
            }
            $id = self::sanitizeZoneId((string) ($zone['id'] ?? ''));
            $name = self::text((string) ($zone['name'] ?? ''), 253);
            if ($id === '' || $name === '') {
                continue;
            }
            $clean[] = ['id' => $id, 'name' => $name];
        }

        return array_slice($clean, 0, 100);
    }

    private static function timestamp(string $value): string
    {
        return strtotime($value) ? $value : '';
    }

    /**
     * @param mixed $value
     */
    private static function unixTimestamp($value): int
    {
        $timestamp = is_scalar($value) ? (int) $value : 0;

        return $timestamp > 0 && $timestamp <= 2147483647 ? $timestamp : 0;
    }

    private static function text(string $value, int $limit): string
    {
        $value = function_exists('wp_strip_all_tags') ? wp_strip_all_tags($value) : strip_tags($value);
        $value = trim($value);

        return function_exists('mb_substr') ? (string) mb_substr($value, 0, $limit) : substr($value, 0, $limit);
    }
}
