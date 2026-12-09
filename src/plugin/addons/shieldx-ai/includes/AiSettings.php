<?php

declare(strict_types=1);

namespace ShieldXAI;

use ShieldX\Support\CryptoBox;

defined('ABSPATH') || exit;

final class AiSettings
{
    public const OPTION_NAME = 'shieldx_ai_settings';
    private const SECRET_CONTEXT = 'shieldx:ai:openrouter-api-key';

    /** @var array<string,mixed> */
    private $settings;

    /**
     * @param array<string,mixed> $settings
     */
    private function __construct(array $settings)
    {
        $this->settings = self::normalize($settings);
    }

    public static function fromWordPress(): self
    {
        $stored = function_exists('get_option') ? get_option(self::OPTION_NAME, []) : [];

        return self::migrateLegacyApiKey(new self(is_array($stored) ? $stored : []));
    }

    /**
     * Only connection-safe values are exposed to UI, status output, exports, and diagnostics.
     *
     * @return array<string,mixed>
     */
    public function publicValues(): array
    {
        return [
            'version' => 1,
            'provider' => 'openrouter',
            'connected' => $this->connected(),
            'model' => (string) $this->settings['model'],
            'model_name' => (string) $this->settings['model_name'],
            'connected_at' => (string) $this->settings['connected_at'],
            'connected_by' => (int) $this->settings['connected_by'],
            'last_tested_at' => (string) $this->settings['last_tested_at'],
            'last_error' => (string) $this->settings['last_error'],
        ];
    }

    public function connected(): bool
    {
        return $this->token() !== '';
    }

    /**
     * This method is intentionally only for server-side request execution.
     */
    public function token(): string
    {
        $stored = (string) $this->settings['api_key'];

        return $stored === '' ? '' : CryptoBox::reveal($stored, self::encryptionKey(), self::SECRET_CONTEXT);
    }

    public function model(): string
    {
        return (string) $this->settings['model'];
    }

    public function modelName(): string
    {
        return (string) $this->settings['model_name'];
    }

    /**
     * Return the durable, non-secret metadata captured when the administrator
     * selected the model. Reviews use this when the six-hour catalogue cache
     * expires, so opening the settings page is never required to initialize a
     * previously selected model.
     *
     * @return array<string,mixed>
     */
    public function modelSnapshot(): array
    {
        $snapshot = isset($this->settings['model_snapshot']) && is_array($this->settings['model_snapshot'])
            ? $this->settings['model_snapshot']
            : [];
        if ($snapshot === [] || (string) ($snapshot['id'] ?? '') !== $this->model()) {
            return [];
        }

        return $snapshot;
    }

    /**
     * @param array<string,mixed> $keyMetadata
     * @return array{ok:bool,settings:AiSettings,message:string}
     */
    public static function connect(string $apiKey, array $keyMetadata = []): array
    {
        $apiKey = trim($apiKey);
        if ($apiKey === '') {
            return ['ok' => false, 'settings' => self::fromWordPress(), 'message' => 'An OpenRouter API key is required.'];
        }
        if (!self::secretStorageReady()) {
            return ['ok' => false, 'settings' => self::fromWordPress(), 'message' => 'Encrypted secret storage is unavailable on this WordPress installation.'];
        }

        $encrypted = CryptoBox::protect($apiKey, self::encryptionKey(), self::SECRET_CONTEXT);
        if ($encrypted === '') {
            return ['ok' => false, 'settings' => self::fromWordPress(), 'message' => 'SHIELD-X could not encrypt the OpenRouter API key.'];
        }

        $current = self::raw();
        $current['api_key'] = $encrypted;
        $current['connected_at'] = gmdate('c');
        $current['connected_by'] = function_exists('get_current_user_id') ? max(0, (int) get_current_user_id()) : 0;
        $current['last_tested_at'] = gmdate('c');
        $current['last_error'] = '';
        $current['key_label'] = self::text((string) ($keyMetadata['label'] ?? ''), 120);

        return ['ok' => true, 'settings' => self::saveRaw($current), 'message' => 'OpenRouter API key stored securely.'];
    }

    public static function disconnect(): void
    {
        if (function_exists('delete_option')) {
            delete_option(self::OPTION_NAME);
        }
    }

    /** @param array<string,mixed> $metadata */
    public function withModel(string $model, string $name = '', array $metadata = []): self
    {
        $stored = self::raw();
        $stored['model'] = self::text($model, 255);
        $stored['model_name'] = self::text($name, 255);
        if ($metadata !== []) {
            $metadata['id'] = $stored['model'];
            $metadata['name'] = $stored['model_name'] !== '' ? $stored['model_name'] : $stored['model'];
            $stored['model_snapshot'] = self::normalizeModelSnapshot($metadata);
        } elseif ((string) (($stored['model_snapshot']['id'] ?? '')) !== $stored['model']) {
            $stored['model_snapshot'] = [];
        }

        return self::saveRaw($stored);
    }

    /**
     * Build request-scoped settings for an administrator-selected alternate
     * model without replacing the durable default model.
     *
     * @param array<string,mixed> $metadata
     */
    public function forRequestModel(string $model, string $name, array $metadata): self
    {
        $request = $this->settings;
        $request['model'] = self::text($model, 255);
        $request['model_name'] = self::text($name, 255);
        $metadata['id'] = $request['model'];
        $metadata['name'] = $request['model_name'] !== '' ? $request['model_name'] : $request['model'];
        $request['model_snapshot'] = self::normalizeModelSnapshot($metadata);

        return new self($request);
    }

    public function withLastError(string $message): self
    {
        $stored = self::raw();
        $stored['last_error'] = self::text($message, 180);
        $stored['last_tested_at'] = gmdate('c');

        return self::saveRaw($stored);
    }

    public function withSuccessfulTest(): self
    {
        $stored = self::raw();
        $stored['last_error'] = '';
        $stored['last_tested_at'] = gmdate('c');

        return self::saveRaw($stored);
    }

    /**
     * @return array{ready:bool,openssl:bool,salts:bool}
     */
    public static function secretStorageStatus(): array
    {
        $openssl = CryptoBox::isAvailable();
        $salts = function_exists('wp_salt') && (string) wp_salt('secure_auth') !== '';

        return ['ready' => $openssl && $salts, 'openssl' => $openssl, 'salts' => $salts];
    }

    public static function secretStorageReady(): bool
    {
        return !empty(self::secretStorageStatus()['ready']);
    }

    /** @return array<string,mixed> */
    private static function raw(): array
    {
        $stored = function_exists('get_option') ? get_option(self::OPTION_NAME, []) : [];

        return self::normalize(is_array($stored) ? $stored : []);
    }

    /** @param array<string,mixed> $settings */
    private static function saveRaw(array $settings): self
    {
        $instance = new self($settings);
        if (function_exists('update_option')) {
            update_option(self::OPTION_NAME, $instance->settings, false);
        }

        return $instance;
    }

    private static function encryptionKey(): string
    {
        return function_exists('wp_salt') ? (string) wp_salt('secure_auth') : '';
    }

    private static function migrateLegacyApiKey(self $instance): self
    {
        $stored = (string) ($instance->settings['api_key'] ?? '');
        if (!CryptoBox::isV2($stored)) {
            return $instance;
        }

        $plaintext = CryptoBox::reveal($stored, self::encryptionKey());
        $migrated = $plaintext !== ''
            ? CryptoBox::protect($plaintext, self::encryptionKey(), self::SECRET_CONTEXT)
            : '';
        if ($migrated === '') {
            return $instance;
        }

        $settings = $instance->settings;
        $settings['api_key'] = $migrated;
        $updated = new self($settings);
        if (function_exists('update_option')) {
            update_option(self::OPTION_NAME, $updated->settings, false);
        }

        return $updated;
    }

    /**
     * @param array<string,mixed> $settings
     * @return array<string,mixed>
     */
    private static function normalize(array $settings): array
    {
        $encrypted = trim((string) ($settings['api_key'] ?? ''));

        return [
            'version' => 1,
            'provider' => 'openrouter',
            'api_key' => CryptoBox::isProtected($encrypted) ? $encrypted : '',
            'key_label' => self::text((string) ($settings['key_label'] ?? ''), 120),
            'model' => self::text((string) ($settings['model'] ?? ''), 255),
            'model_name' => self::text((string) ($settings['model_name'] ?? ''), 255),
            'model_snapshot' => self::normalizeModelSnapshot(
                isset($settings['model_snapshot']) && is_array($settings['model_snapshot'])
                    ? $settings['model_snapshot']
                    : []
            ),
            'connected_at' => self::text((string) ($settings['connected_at'] ?? ''), 40),
            'connected_by' => max(0, (int) ($settings['connected_by'] ?? 0)),
            'last_tested_at' => self::text((string) ($settings['last_tested_at'] ?? ''), 40),
            'last_error' => self::text((string) ($settings['last_error'] ?? ''), 180),
        ];
    }

    /**
     * @param array<string,mixed> $model
     * @return array<string,mixed>
     */
    private static function normalizeModelSnapshot(array $model): array
    {
        $id = self::text(isset($model['id']) && is_scalar($model['id']) ? (string) $model['id'] : '', 255);
        $contextLength = max(0, min(10000000, (int) ($model['context_length'] ?? 0)));
        if ($id === '' || $contextLength === 0) {
            return [];
        }

        return [
            'id' => $id,
            'name' => self::text(isset($model['name']) && is_scalar($model['name']) ? (string) $model['name'] : $id, 255),
            'context_length' => $contextLength,
            'prompt_price' => self::price($model['prompt_price'] ?? ''),
            'completion_price' => self::price($model['completion_price'] ?? ''),
            'zdr' => true,
        ];
    }

    /** @param mixed $value */
    private static function price($value): string
    {
        if (!is_scalar($value) || !is_numeric((string) $value)) {
            return '';
        }

        return substr((string) $value, 0, 32);
    }

    private static function text(string $value, int $limit): string
    {
        $value = trim($value);

        return function_exists('mb_substr') ? (string) mb_substr($value, 0, $limit) : substr($value, 0, $limit);
    }
}
