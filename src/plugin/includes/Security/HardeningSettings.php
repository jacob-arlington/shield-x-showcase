<?php

declare(strict_types=1);

namespace ShieldX\Security;

defined('ABSPATH') || exit;

use ShieldX\Core\RequestCache;

final class HardeningSettings
{
    public const OPTION_NAME = 'shieldx_hardening_settings';
    public const RESERVED_ADMIN_GATE_KEY = 'secretpath';

    public const RESPONSE_HEADER_MIME_TYPE_PROTECTION = 'mime_type_protection';
    public const RESPONSE_HEADER_FRAME_EMBEDDING_PROTECTION = 'frame_embedding_protection';
    public const RESPONSE_HEADER_REFERRER_PRIVACY = 'referrer_privacy';
    public const RESPONSE_HEADER_CROSS_DOMAIN_POLICY = 'cross_domain_policy';
    public const RESPONSE_HEADER_HIDE_POWERED_BY = 'hide_powered_by';
    public const RESPONSE_HEADER_HSTS = 'hsts';
    public const RESPONSE_HEADER_PERMISSIONS_POLICY = 'permissions_policy';

    /**
     * @var array<string,bool|string|array<string,bool>>
     */
    private $settings;

    /**
     * @param array<string,mixed> $settings
     */
    public function __construct(array $settings = [])
    {
        $this->settings = self::normalize($settings);
    }

    public static function fromWordPress(): self
    {
        $cached = RequestCache::get(self::class);
        if ($cached instanceof self) {
            return $cached;
        }

        $savedSettings = function_exists('get_option') ? get_option(self::OPTION_NAME, null) : null;
        $settings = is_array($savedSettings) ? $savedSettings : [];
        $instance = new self($settings);
        RequestCache::rememberOption(self::class, self::OPTION_NAME, $instance);

        return $instance;
    }

    /**
     * @return array<string,bool|string|array<string,bool>>
     */
    public function all(): array
    {
        return [
            'hide_wordpress_signature' => $this->hideWordPressSignature(),
            'force_ssl_enabled' => $this->forceSslEnabled(),
            'disable_file_edit' => $this->disableFileEdit(),
            'response_headers' => $this->responseHeaders(),
            'generic_login_errors' => $this->genericLoginErrors(),
            'block_xmlrpc' => $this->blockXmlRpc(),
            'allow_jetpack_xmlrpc' => $this->xmlRpcMode() === 'trusted',
            'disable_pingbacks' => $this->disablePingbacks(),
            'disable_admin_scripts_concatenation' => $this->disableAdminScriptsConcatenation(),
            'block_author_scans' => $this->blockAuthorScans(),
            'block_user_enumeration' => $this->blockUserEnumeration(),
            'bot_protection_enabled' => $this->botProtectionEnabled(),
            'direct_core_access_protection' => $this->directCoreAccessProtection(),
            'sensitive_file_protection' => $this->sensitiveFileProtection(),
            'directory_browsing_protection' => $this->directoryBrowsingProtection(),
            'data_php_execution_protection' => $this->dataPhpExecutionProtection(),
            'web_root_protection' => $this->webRootProtection(),
            'well_known_paths' => $this->wellKnownPaths(),
            'blocked_backup_folders' => implode(',', $this->blockedBackupFolders()),
            'admin_gate_enabled' => $this->adminGateEnabled(),
            'admin_gate_key' => $this->adminGateKey(),
            'admin_gate_strict_cookie' => $this->adminGateStrictCookie(),
            'admin_entry_url' => $this->adminEntryUrl(),
        ];
    }

    public function hideWordPressSignature(): bool
    {
        return $this->settings['hide_wordpress_signature'];
    }

    public function forceSslEnabled(): bool
    {
        return $this->settings['force_ssl_enabled'];
    }

    public function disableFileEdit(): bool
    {
        return $this->settings['disable_file_edit'];
    }

    /**
     * @return array<string,bool>
     */
    public function responseHeaders(): array
    {
        return $this->settings['response_headers'];
    }

    public function responseHeaderEnabled(string $header): bool
    {
        return in_array($header, self::responseHeaderKeys(), true)
            && !empty($this->settings['response_headers'][$header]);
    }

    public function hasResponseHeaders(): bool
    {
        return in_array(true, $this->settings['response_headers'], true);
    }

    /**
     * @return array<int,string>
     */
    public static function responseHeaderKeys(): array
    {
        return array_keys(self::defaultResponseHeaders());
    }

    /**
     * @return array<string,bool>
     */
    public static function defaultResponseHeaders(): array
    {
        return [
            self::RESPONSE_HEADER_MIME_TYPE_PROTECTION => true,
            self::RESPONSE_HEADER_FRAME_EMBEDDING_PROTECTION => true,
            self::RESPONSE_HEADER_REFERRER_PRIVACY => true,
            self::RESPONSE_HEADER_CROSS_DOMAIN_POLICY => true,
            self::RESPONSE_HEADER_HIDE_POWERED_BY => true,
            self::RESPONSE_HEADER_HSTS => false,
            self::RESPONSE_HEADER_PERMISSIONS_POLICY => false,
        ];
    }

    /**
     * @param array<int,string> $selected
     * @return array<string,bool>
     */
    public static function responseHeadersFromSelection(array $selected): array
    {
        $selected = array_flip($selected);
        $headers = [];

        foreach (self::responseHeaderKeys() as $header) {
            $headers[$header] = isset($selected[$header]);
        }

        return $headers;
    }

    /**
     * @param array<string,mixed> $headers
     */
    public static function defaultResponseHeadersEnabled(array $headers): bool
    {
        foreach (self::defaultResponseHeaders() as $header => $enabledByDefault) {
            if ($enabledByDefault && empty($headers[$header])) {
                return false;
            }
        }

        return true;
    }

    public function genericLoginErrors(): bool
    {
        return $this->settings['generic_login_errors'];
    }

    public function blockXmlRpc(): bool
    {
        return $this->settings['block_xmlrpc'];
    }

    public function xmlRpcMode(): string
    {
        if (!$this->blockXmlRpc()) {
            return 'allow';
        }

        return $this->settings['allow_jetpack_xmlrpc'] ? 'trusted' : 'block';
    }

    public function disablePingbacks(): bool
    {
        return $this->settings['disable_pingbacks'];
    }

    public function disableAdminScriptsConcatenation(): bool
    {
        return $this->settings['disable_admin_scripts_concatenation'];
    }

    public function blockUserEnumeration(): bool
    {
        return $this->settings['block_user_enumeration'];
    }

    public function blockAuthorScans(): bool
    {
        return $this->settings['block_author_scans'];
    }

    public function botProtectionEnabled(): bool
    {
        return $this->settings['bot_protection_enabled'];
    }

    public function directCoreAccessProtection(): bool
    {
        return $this->settings['direct_core_access_protection'];
    }

    public function sensitiveFileProtection(): bool
    {
        return $this->settings['sensitive_file_protection'];
    }

    public function directoryBrowsingProtection(): bool
    {
        return $this->settings['directory_browsing_protection'];
    }

    public function dataPhpExecutionProtection(): bool
    {
        return $this->settings['data_php_execution_protection'];
    }

    /** Server rules for missing paths, hidden files and leaked files outside WordPress. */
    public function webRootProtection(): bool
    {
        return $this->settings['web_root_protection'];
    }

    /** Extra paths below /.well-known/ that stay with WordPress, one per line. */
    public function wellKnownPaths(): string
    {
        return $this->settings['well_known_paths'];
    }

    /** @return array<int,string> */
    public function blockedBackupFolders(): array
    {
        return $this->settings['blocked_backup_folders'] === '' ? [] : explode(',', $this->settings['blocked_backup_folders']);
    }

    public function adminGateEnabled(): bool
    {
        return $this->settings['admin_gate_enabled'];
    }

    public function adminGateKey(): string
    {
        return $this->settings['admin_gate_key'];
    }

    public function adminGateStrictCookie(): bool
    {
        return $this->settings['admin_gate_strict_cookie'];
    }

    public function adminEntryUrl(): string
    {
        $path = '?' . rawurlencode($this->adminGateKey());

        return function_exists('admin_url') ? admin_url('/' . $path) : '/wp-admin/' . $path;
    }

    /**
     * @param array<string,mixed>|null $advancedSettings
     */
    public function save(bool $hideSignature, bool $adminGateEnabled, string $adminGateKey, bool $forceSslEnabled, bool $disableFileEdit, array $responseHeaders, ?array $advancedSettings = null): bool
    {
        $advancedSettings = $advancedSettings === null ? $this->advancedSettings() : $advancedSettings;
        if (!self::isValidAdminGateKey($adminGateKey) || ($adminGateEnabled && self::isReservedAdminGateKey($adminGateKey))) {
            throw new \InvalidArgumentException('A valid unique SHIELD-X admin gate keyword is required.');
        }

        $next = self::normalize(array_merge([
            'hide_wordpress_signature' => $hideSignature,
            'force_ssl_enabled' => $forceSslEnabled,
            'disable_file_edit' => $disableFileEdit,
            'response_headers' => $responseHeaders,
            'admin_gate_enabled' => $adminGateEnabled,
            'admin_gate_key' => $adminGateKey,
        ], $advancedSettings));

        if (function_exists('update_option')) {
            $updated = update_option(self::OPTION_NAME, $next, false);
            if (!RequestCache::confirmOptionWrite(self::OPTION_NAME, $next, $updated)) {
                return false;
            }
        }

        $this->settings = $next;
        RequestCache::rememberOption(self::class, self::OPTION_NAME, $this);
        return true;
    }

    /**
     * @param array<string,mixed> $settings
     * @return array<string,bool|string|array<string,bool>>
     */
    private static function normalize(array $settings): array
    {
        return [
            'hide_wordpress_signature' => array_key_exists('hide_wordpress_signature', $settings)
                ? self::toBool($settings['hide_wordpress_signature'])
                : true,
            'force_ssl_enabled' => array_key_exists('force_ssl_enabled', $settings)
                ? self::toBool($settings['force_ssl_enabled'])
                : false,
            'disable_file_edit' => array_key_exists('disable_file_edit', $settings)
                ? self::toBool($settings['disable_file_edit'])
                : true,
            'response_headers' => self::normalizeResponseHeaders($settings),
            'generic_login_errors' => array_key_exists('generic_login_errors', $settings)
                ? self::toBool($settings['generic_login_errors'])
                : false,
            'block_xmlrpc' => array_key_exists('block_xmlrpc', $settings)
                ? self::toBool($settings['block_xmlrpc'])
                : false,
            'allow_jetpack_xmlrpc' => self::toBool($settings['block_xmlrpc'] ?? false)
                && self::toBool($settings['allow_jetpack_xmlrpc'] ?? false),
            'disable_pingbacks' => array_key_exists('disable_pingbacks', $settings)
                ? self::toBool($settings['disable_pingbacks'])
                : false,
            'disable_admin_scripts_concatenation' => array_key_exists('disable_admin_scripts_concatenation', $settings)
                ? self::toBool($settings['disable_admin_scripts_concatenation'])
                : false,
            'block_user_enumeration' => self::toBool($settings['block_user_enumeration'] ?? ($settings['block_author_scans'] ?? false)),
            'block_author_scans' => array_key_exists('block_author_scans', $settings)
                ? self::toBool($settings['block_author_scans'])
                : false,
            'bot_protection_enabled' => array_key_exists('bot_protection_enabled', $settings)
                ? self::toBool($settings['bot_protection_enabled'])
                : false,
            'direct_core_access_protection' => array_key_exists('direct_core_access_protection', $settings)
                ? self::toBool($settings['direct_core_access_protection'])
                : false,
            'sensitive_file_protection' => array_key_exists('sensitive_file_protection', $settings)
                ? self::toBool($settings['sensitive_file_protection'])
                : false,
            'directory_browsing_protection' => array_key_exists('directory_browsing_protection', $settings)
                ? self::toBool($settings['directory_browsing_protection'])
                : false,
            'data_php_execution_protection' => array_key_exists('data_php_execution_protection', $settings)
                ? self::toBool($settings['data_php_execution_protection'])
                : false,
            'web_root_protection' => self::toBool($settings['web_root_protection'] ?? false),
            'well_known_paths' => WebRootRules::normalizePaths(self::toText($settings['well_known_paths'] ?? '')),
            'blocked_backup_folders' => WebRootRules::normalizeBackupFolders(self::toText($settings['blocked_backup_folders'] ?? '')),
            // Keep the admin gate opt-in so fresh installs do not look broken
            // when someone opens the normal /wp-admin/ URL before setup.
            'admin_gate_enabled' => array_key_exists('admin_gate_enabled', $settings)
                ? self::toBool($settings['admin_gate_enabled'])
                : false,
            'admin_gate_key' => array_key_exists('admin_gate_key', $settings)
                ? (self::sanitizeAdminGateKey((string) $settings['admin_gate_key']) ?: self::generateAdminGateKey())
                : self::generateAdminGateKey(),
            'admin_gate_strict_cookie' => array_key_exists('admin_gate_strict_cookie', $settings)
                ? self::toBool($settings['admin_gate_strict_cookie'])
                : false,
        ];
    }

    /**
     * @param mixed $value
     */
    private static function toBool($value): bool
    {
        if (is_bool($value)) {
            return $value;
        }

        return in_array((string) $value, ['1', 'true', 'yes', 'on'], true);
    }

    /**
     * @param mixed $value
     */
    private static function toText($value): string
    {
        return is_scalar($value) ? (string) $value : '';
    }

    public static function isReservedAdminGateKey(string $key): bool
    {
        return self::sanitizeAdminGateKey($key) === self::RESERVED_ADMIN_GATE_KEY;
    }

    public static function isValidAdminGateKey(string $key): bool
    {
        return preg_match('/^[a-z0-9_-]{3,48}$/D', $key) === 1;
    }

    private static function sanitizeAdminGateKey(string $key): string
    {
        $key = trim($key);

        if (function_exists('sanitize_key')) {
            $key = sanitize_key($key);
        } else {
            $key = strtolower((string) preg_replace('/[^a-zA-Z0-9_-]/', '', $key));
        }

        return preg_match('/^[a-z0-9_-]{3,48}$/', $key) === 1 ? $key : '';
    }

    private static function generateAdminGateKey(): string
    {
        $salt = function_exists('wp_salt') ? wp_salt('auth') : '';
        if ($salt !== '') {
            // Keep the proposed key consistent across form loads without writing settings during a read.
            $site = function_exists('get_current_blog_id') ? get_current_blog_id() : 0;
            return 'sx-' . substr(hash_hmac('sha256', 'shieldx-admin-gate-default:' . $site, $salt), 0, 16);
        }
        try {
            return 'sx-' . bin2hex(random_bytes(8));
        } catch (\Throwable $error) {
            if (function_exists('wp_generate_password')) {
                $generated = sanitize_key((string) wp_generate_password(20, false, false));
                if ($generated !== '') {
                    return $generated;
                }
            }
        }

        return '';
    }

    /**
     * @return array<string,bool|string>
     */
    private function advancedSettings(): array
    {
        return [
            'block_xmlrpc' => $this->blockXmlRpc(),
            'allow_jetpack_xmlrpc' => $this->xmlRpcMode() === 'trusted',
            'generic_login_errors' => $this->genericLoginErrors(),
            'disable_pingbacks' => $this->disablePingbacks(),
            'disable_admin_scripts_concatenation' => $this->disableAdminScriptsConcatenation(),
            'block_author_scans' => $this->blockAuthorScans(),
            'block_user_enumeration' => $this->blockUserEnumeration(),
            'bot_protection_enabled' => $this->botProtectionEnabled(),
            'direct_core_access_protection' => $this->directCoreAccessProtection(),
            'sensitive_file_protection' => $this->sensitiveFileProtection(),
            'directory_browsing_protection' => $this->directoryBrowsingProtection(),
            'data_php_execution_protection' => $this->dataPhpExecutionProtection(),
            'web_root_protection' => $this->webRootProtection(),
            'well_known_paths' => $this->wellKnownPaths(),
            'blocked_backup_folders' => implode(',', $this->blockedBackupFolders()),
            'admin_gate_strict_cookie' => $this->adminGateStrictCookie(),
        ];
    }

    /**
     * @param array<string,mixed> $settings
     * @return array<string,bool>
     */
    private static function normalizeResponseHeaders(array $settings): array
    {
        $defaults = self::defaultResponseHeaders();
        if (array_key_exists('hsts_enabled', $settings)) {
            $defaults[self::RESPONSE_HEADER_HSTS] = self::toBool($settings['hsts_enabled']);
        }
        $configured = isset($settings['response_headers']) && is_array($settings['response_headers'])
            ? $settings['response_headers']
            : null;

        if ($configured === null) {
            return $defaults;
        }

        foreach ($defaults as $header => $default) {
            $defaults[$header] = array_key_exists($header, $configured)
                ? self::toBool($configured[$header])
                : $default;
        }

        return $defaults;
    }
}
